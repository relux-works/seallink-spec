"""Task 4 (slice F): contract/framework seal creation MTP vs assent issued_at chronology across ALL security
cases (+ refusal matrix + trace-02).  Reports: number of (contract, assent) pairs, how many have
seal_block_time < issued_at, == issued_at (boundary), > issued_at (violation), seal unconfirmed/missing,
and the verdict/refusal of cases where the seal is created AFTER the assent was issued."""
import sys, os, json, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, load_matrix, REPO

def contracts_and_assents(inp):
    """yield (contract_payload, [assent payloads targeting it], role) from runner inputs / bundles"""
    out = []
    def env_payload(e):
        if isinstance(e, dict) and isinstance(e.get('payload'), dict):
            return e['payload']
        if isinstance(e, dict) and e.get('type') == 'seallink-contract/1':
            return e   # contracts are unsigned plain objects
        return None
    def collect(container):
        if not isinstance(container, dict): return
        con = env_payload(container.get('contract')) if 'contract' in container else None
        ass = []
        for k in ('assent', 'assents', 'contract_assents'):
            v = container.get(k)
            if isinstance(v, dict): v = [v]
            if isinstance(v, list):
                ass += [env_payload(a) for a in v if env_payload(a)]
        if con: out.append((con, ass, 'contract'))
        fw = env_payload(container.get('framework_contract')) if 'framework_contract' in container else None
        fass = []
        v = container.get('framework_assents')
        if isinstance(v, list): fass = [env_payload(a) for a in v if env_payload(a)]
        if fw: out.append((fw, fass + ass, 'framework'))
    collect(inp)
    collect(inp.get('bundle') if isinstance(inp.get('bundle'), dict) else None)
    return out

def seal_time(chain, seal):
    txs = (chain or {}).get('txs') or {}
    tx = txs.get(seal.get('txid')) if isinstance(seal, dict) else None
    if not tx: return None, 'seal-tx-missing'
    if tx.get('confirmed_height') is None: return None, 'seal-unconfirmed'
    return tx.get('block_time'), 'ok'

def scan_case(cid, runner, verdict, code, inp, stats, rows):
    chain = inp.get('chain') or {}
    for con, ass, role in contracts_and_assents(inp):
        seal = con.get('seal')
        if not isinstance(seal, dict):
            stats[(role, 'no-seal')] += 1; continue
        bt, st = seal_time(chain, seal)
        if st != 'ok':
            stats[(role, st)] += 1; continue
        if bt is None:
            stats[(role, 'seal-no-block_time')] += 1; continue
        for a in ass:
            ia = a.get('issued_at')
            if not isinstance(ia, int): continue
            rel = '<' if bt < ia else ('==' if bt == ia else '>')
            stats[(role, rel)] += 1
            if rel != '<':
                rows.append((cid, runner, verdict, code, role, 'seal_mtp=%s' % bt, 'issued_at=%s' % ia, rel))

def main():
    stats = collections.Counter(); rows = []
    n = 0
    for c in iter_security_cases():
        n += 1
        scan_case(c['id'], c['runner'], c['expected_verdict'], c['expected_refusal'], c['inputs'], stats, rows)
    m = load_matrix()
    for c in m['cases']:
        scan_case('matrix:' + c['code'], c['runner'], 'REFUSE', c['expected_refusal'], c['inputs'], stats, rows)
    t2 = json.load(open(os.path.join(REPO, 'vectors', 'trace-02-guardian-succession-assent.json')))
    def walk(o, path):
        if isinstance(o, dict):
            if 'chain' in o and ('contract' in o or 'bundle' in o):
                scan_case('trace-02' + path, 'trace', '?', None, o, stats, rows)
            for k, v in o.items(): walk(v, path + '/' + k)
        elif isinstance(o, list):
            for i, v in enumerate(o): walk(v, path + '[%d]' % i)
    walk(t2, '')
    print('security cases scanned:', n)
    for k, v in sorted(stats.items(), key=str):
        print('  ', k, v)
    print('pairs with seal_mtp >= assent.issued_at:')
    for r in rows: print('  ', r)
    return stats, rows

if __name__ == '__main__':
    main()
