"""Residue H-7 (prior F-02): classify every contract/framework seal in every security case per SPEC-05:63 (D23 mapping)
 (i) omitted seal / creation tx absent or unconfirmed / missing vout / spk != compile -> CONTRACT_SEAL_MISSING
 (ii) confirmed matching seal spent or absent_from_utxo -> SEAL_SPENT (closing)
 (iii) confirmed matching seal shallow (< operator_min_depth) or inconclusive spend read -> SEAL_UNAVAILABLE
and compare with expected codes for cases whose expected code is one of these. Clean-room (vectors + text)."""
import sys, os, json, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases
import cl_ledger as C
CODES = {'CONTRACT_SEAL_MISSING', 'SEAL_UNAVAILABLE', 'SEAL_SPENT', 'CHAIN_DEPTH_INSUFFICIENT'}

def contracts(inp):
    b = inp.get('bundle') if isinstance(inp.get('bundle'), dict) else {}
    for src, env in (('contract', inp.get('contract')), ('bundle.contract', b.get('contract')), ('bundle.framework', b.get('framework_contract')),
                     ('contract_env', inp.get('contract_env')), ('framework_contract_env', inp.get('framework_contract_env'))):
        if isinstance(env, dict):
            p = env.get('payload', env)
            if isinstance(p, dict) and p.get('type') == 'seallink-contract/1':
                yield src, p

def classify(seal, ch, min_depth):
    if not isinstance(seal, dict): return 'omitted->CONTRACT_SEAL_MISSING'
    txs = ch.get('txs') or {}
    tx = txs.get(seal.get('txid'))
    if tx is None: return 'tx-absent->CONTRACT_SEAL_MISSING'
    if tx.get('confirmed_height') is None: return 'unconfirmed->CONTRACT_SEAL_MISSING'
    o = (tx.get('outputs') or {}).get(str(seal.get('vout')))
    if o is None: return 'no-vout->CONTRACT_SEAL_MISSING'
    try:
        spk = C.compile_policy(seal.get('script_policy'))
        spk = spk[1].hex()
    except Exception as e:
        spk = 'ERR'
    if spk != 'ERR' and o.get('script_pubkey_hex') != spk:
        return 'spk-mismatch->CONTRACT_SEAL_MISSING'
    if o.get('spent_by_txid') or tx.get('absent_from_utxo') or o.get('absent_from_utxo'):
        sp = txs.get(o.get('spent_by_txid')) if o.get('spent_by_txid') else None
        return 'spent(%s)->SEAL_SPENT' % ('mempool' if sp and sp.get('in_mempool') else 'confirmed' if sp else 'absent/unknown-spender')
    depth = ch.get('tip_height', 0) - tx['confirmed_height'] + 1
    if depth < max(1, min_depth): return 'shallow->SEAL_UNAVAILABLE'
    return 'unspent' + ('' if spk != 'ERR' else '(spk-uncompiled)')

if __name__ == '__main__':
    rows = []; tally = collections.Counter()
    for c in iter_security_cases():
        inp = c['inputs']; ch = inp.get('chain') or {}
        md = inp.get('operator_min_depth') or (inp.get('executor_cfg') or {}).get('operator_min_depth') or 1
        cl = [(src, classify(p.get('seal'), ch, md)) for src, p in contracts(inp)]
        if not cl: continue
        exp = c['expected_refusal']
        if exp in CODES or any(not k.startswith('unspent') for _, k in cl):
            rows.append((c['runner'], c['id'], c['expected_verdict'], exp, cl, c.get('allow_malformed_chain')))
    other = collections.Counter()
    for r in rows:
        derived = [k.split('->')[-1] for _, k in r[4] if '->' in k]
        if r[3] not in CODES:
            other[r[0]] += 1   # expected code unrelated to seals (e.g. verify_assent does not evaluate contract seals; termination expects a spent seal)
            continue
        st = 'MATCH' if (r[3] in derived) else ('NO-CONTRACT-SEAL-DEFECT(other seal/closure)' if not derived else 'DIFF')
        tally[st] += 1
        print(st, r[0], r[1], r[2], r[3], r[4], 'malformed_ok' if r[5] else '')
    print('TALLY (rows whose expected code is a seal code):', dict(tally))
    print('rows with a non-unspent contract seal but an unrelated expected code (not compared):', dict(other))
