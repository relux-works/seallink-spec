"""E3-F11: D21-FIX-25 framework-assent T_ref fallback (framework not 0x07-anchored -> child contract_anchor_txid) has one
vector, and it ADMITs under both the fallback rule and the plain "unanchored framework -> decision_now" rule, so it does
not discriminate. Also lists framework vectors whose child contract is anchored only via the grant 0x01/0x02 issuance
(no contract_anchor_txid), where the fallback target is not defined by the text."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, quote, finish, run

SLACK = 7200; MAXL = 259200


def anchored_ok(a, t_ref):
    return a['issued_at'] <= t_ref + SLACK and t_ref < a['expires_at'] and a['expires_at'] - a['issued_at'] <= MAXL and t_ref - a['issued_at'] <= MAXL


def live_ok(a, now):
    return a['issued_at'] <= now < a['expires_at'] and a['expires_at'] - a['issued_at'] <= MAXL and now - a['issued_at'] <= MAXL


def main():
    quote('spec/SPEC-05-contracts-and-credentials.md', 46, 'for a framework contract, using `framework_anchor_txid` when `0x07`-anchored, else falling back to the bound child contract\'s `contract_anchor_txid`')
    quote('spec/SPEC-05-contracts-and-credentials.md', 46, 'OR a confirmed **`0x01` or `0x02`** grant issuance anchor for a contract-bound sealed grant')
    quote('spec/SPEC-05-contracts-and-credentials.md', 53, 'For live **unanchored** contracts (`anchor_height == None`')
    cs = security_cases()
    c = cs['d21-fix25-child-contract-0x07-framework-tref-fallback-admit']
    b = c['inputs']['bundle']; ch = c['inputs']['chain']
    t_ref = ch['txs'][b['contract_anchor_txid']]['block_time']
    now = ch['now']
    res = [(a['payload']['party_id'], anchored_ok(a['payload'], t_ref), live_ok(a['payload'], now)) for a in b['framework_assents']]
    print(f'  fallback T_ref (child 0x07 block_time MTP) = {t_ref}; decision_now = {now}; framework_anchor_txid present = {"framework_anchor_txid" in b}')
    print('  (party, passes-with-fallback, passes-as-unanchored):', res, '-> vector', c['expected_verdict'])
    nondisc = all(x[1] and x[2] for x in res)
    undefined = []
    for cid, cc in cs.items():
        bb = (cc['inputs'].get('bundle') or {}) if cc['runner'] == 'invocation' else {}
        if isinstance(bb, dict) and 'framework_contract' in bb and 'framework_anchor_txid' not in bb and 'contract_anchor_txid' not in bb:
            undefined.append((cid, cc['expected_verdict'], cc['expected_refusal']))
    print(f'  framework vectors with neither framework_anchor_txid nor contract_anchor_txid (fallback target undefined): {len(undefined)}')
    for u in undefined:
        print('    ', u)
    finish(nondisc, 'the only D21-FIX-25 fallback vector passes under both the fallback and the unanchored rule; fallback for grant-anchored child contracts is undefined')


run(main)
