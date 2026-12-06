#!/usr/bin/env python3
"""F-02 PoC: contract-seal state -> refusal-code mapping is contradictory across SPEC-05 §2.3, SPEC-02 §2.2/§6.1 and
registry/refusal-codes.json, and two canonical vectors pin CONTRACT_SEAL_MISSING where the owning text maps the
observed ChainView state to SEAL_UNAVAILABLE (or CHAIN_FRAME_INVALID).

Vectors:
  d17-mut-contract-seal-missing-tx-refuse (invocation): contract.seal.txid absent from txs[] AND not in absent_txids
      -> SPEC-02:68 "an omitted txid NOT listed in absent_txids is inconclusive and MUST fail closed";
         SPEC-05:63 "CONTRACT_SEAL_MISSING on conclusive absence/mismatch; SEAL_UNAVAILABLE on inconclusive read";
         SPEC-02:292/298 (contract seals explicitly): "Creation tx unknown, unconfirmed ... -> SEAL_UNAVAILABLE"
      => text: SEAL_UNAVAILABLE; vector: CONTRACT_SEAL_MISSING.
  d19-mc6-term-0x08-seal-missing-refuse (termination, spend_txid given): seal creation tx present but in_mempool / unconfirmed
      -> SPEC-02:298 "unconfirmed -> SEAL_UNAVAILABLE"; SPEC-05:73 (spend_txid path) "MUST confirm that contract.seal itself is
         confirmed ... (CHAIN_FRAME_INVALID if not)"
      => text: SEAL_UNAVAILABLE or CHAIN_FRAME_INVALID; vector: CONTRACT_SEAL_MISSING.
Controls (same ChainView semantics, other seal kinds): d8-m3-missing-stop-coin-tx-fails-closed-refuse (missing creation tx ->
SEAL_UNAVAILABLE), branch-seal-depth-insufficient (-> SEAL_UNAVAILABLE).  The registry descriptions of CONTRACT_SEAL_MISSING
("absent, unconfirmed, or has mismatched ScriptPolicy") and SEAL_UNAVAILABLE ("unconfirmed, has mismatched script ... or chain
read is inconclusive") overlap, so the corpus supports both codes; retryable differs (false vs true).
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import load_security_cases, anchor, run, REPO

MISSING = 'd17-mut-contract-seal-missing-tx-refuse'
UNCONF = 'd19-mc6-term-0x08-seal-missing-refuse'
CTRL_STOP = 'd8-m3-missing-stop-coin-tx-fails-closed-refuse'
CTRL_DEPTH = 'branch-seal-depth-insufficient'
SHALLOW = 'd17-mut-contract-seal-depth-insufficient-unavailable-refuse'


def contract_of(case):
    i = case['inputs']
    if isinstance(i.get('bundle'), dict) and isinstance(i['bundle'].get('contract'), dict):
        return i['bundle']['contract']
    return i.get('contract')


def main():
    print('[1] anchors')
    ok = all([
        anchor('spec/SPEC-05-contracts-and-credentials.md', 63, '(`CONTRACT_SEAL_MISSING` on conclusive absence/mismatch; `SEAL_UNAVAILABLE` on inconclusive read)'),
        anchor('spec/SPEC-05-contracts-and-credentials.md', 73, 'the verifier MUST confirm that `contract.seal` itself is confirmed on the active chain'),
        anchor('spec/SPEC-05-contracts-and-credentials.md', 73, '(`CHAIN_FRAME_INVALID` if not)'),
        anchor('spec/SPEC-02-ledger-and-names.md', 68, 'an omitted txid NOT listed in `absent_txids` is inconclusive and MUST fail closed'),
        anchor('spec/SPEC-02-ledger-and-names.md', 292, 'Every standard revocable seal (grant seal, contract seal'),
        anchor('spec/SPEC-02-ledger-and-names.md', 298, 'Creation tx unknown, unconfirmed, depth `< effective_depth`, script mismatches `ScriptPolicy`, or node read inconclusive. | **`unavailable`**'),
    ])
    reg = {c['code']: c for c in json.load(open(os.path.join(REPO, 'registry', 'refusal-codes.json')))['codes']}
    csm, su = reg['CONTRACT_SEAL_MISSING'], reg['SEAL_UNAVAILABLE']
    print('  registry CONTRACT_SEAL_MISSING: %r retryable=%s' % (csm['description'], csm['retryable']))
    print('  registry SEAL_UNAVAILABLE    : %r retryable=%s' % (su['description'], su['retryable']))
    overlap = 'unconfirmed' in csm['description'] and 'unconfirmed' in su['description'] and 'mismatched' in csm['description'] and 'mismatched script' in su['description']
    print('  registry descriptions overlap on "unconfirmed" and "mismatched script":', overlap)
    cs = load_security_cases(ids={MISSING, UNCONF, CTRL_STOP, CTRL_DEPTH, SHALLOW})
    print('[2] vectors')
    m = cs[MISSING]; ch = m['inputs']['chain']; seal = contract_of(m)['seal']
    m_state = (seal['txid'] in ch.get('txs', {}), seal['txid'] in (ch.get('absent_txids') or []), ch.get('txindex'))
    print('  %s (%s): expected %s/%s; seal tx in txs=%s, in absent_txids=%s, txindex=%s -> text: inconclusive => SEAL_UNAVAILABLE'
          % (MISSING, m['runner'], m['expected_verdict'], m['expected_refusal'], *m_state))
    u = cs[UNCONF]; ch2 = u['inputs']['chain']; seal2 = u['inputs']['contract']['seal']; tx2 = ch2['txs'].get(seal2['txid']) or {}
    u_state = (bool(tx2), tx2.get('confirmed_height'), tx2.get('in_mempool'), bool(u['inputs'].get('spend_txid')))
    print('  %s (%s): expected %s/%s; seal tx present=%s confirmed_height=%s in_mempool=%s spend_txid=%s -> text: SEAL_UNAVAILABLE (SPEC-02:298) or CHAIN_FRAME_INVALID (SPEC-05:73)'
          % (UNCONF, u['runner'], u['expected_verdict'], u['expected_refusal'], *u_state))
    for cid in (CTRL_STOP, CTRL_DEPTH, SHALLOW):
        c = cs[cid]
        print('  control %s (%s): expected %s/%s | %s' % (cid, c['runner'], c['expected_verdict'], c['expected_refusal'], c['note'][:110]))
    controls = (cs[CTRL_STOP]['expected_refusal'], cs[CTRL_DEPTH]['expected_refusal'], cs[SHALLOW]['expected_refusal']) == ('SEAL_UNAVAILABLE',) * 3
    confirmed = (ok and overlap and controls
                 and m['expected_refusal'] == 'CONTRACT_SEAL_MISSING' and m_state == (False, False, True)
                 and u['expected_refusal'] == 'CONTRACT_SEAL_MISSING' and u_state[0] and u_state[1] is None and u_state[2] is True)
    if confirmed:
        print('RESULT: CONFIRMED 2 canonical vectors pin CONTRACT_SEAL_MISSING for an inconclusive (not-proven-absent) and an unconfirmed contract seal, '
              'where SPEC-05:63 + SPEC-02:68/298 give SEAL_UNAVAILABLE (SPEC-05:73: CHAIN_FRAME_INVALID); only the overlapping registry description supports the vectors')
        return 0
    print('RESULT: NOT-CONFIRMED ok=%s overlap=%s controls=%s m_state=%s u_state=%s' % (ok, overlap, controls, m_state, u_state))
    return 1


if __name__ == '__main__':
    run(main)
