#!/usr/bin/env python3
"""P2-01: S3:79 `bnd-delegation-exact-ordinal-upper-and-window-bounds-admit` — R8.5 "parent without quota" rule.

Usage: python -P -s poc_r85_unquoted_parent_pool.py [<checkout>]

1. Runs the published S3:79 row through the reference (ADMIT).
2. Rebuilds the row with the generator code (tools/build_boundary_suite.py §3n) parameterised by
   (pool_max, parent quota) and checks that pool=10/parent-unquoted reproduces the published inputs byte-for-byte.
3. Probes pool = 10, 1000, 2^53-1, 2^64-1 with the parent unchanged; parent quota 9 / 10 with pool 10;
   and the peers' single-field fix (parent quota 10).
4. Re-runs every probe under a "text-literal" R8.5 (SPEC-06:105 final clause with empty sum = 0) and shows the
   published row flips to REFUSE/GRANT_CHILD_WIDER (= Go and Rust).
5. Runs every canonical shard/matrix row that carries a delegating grant under the literal variant and lists
   which rows change: shows S3:79 is the ONLY canonical row pinning the unstated rule.
"""
import copy, json, sys, os, inspect, re
C = sys.argv[1] if len(sys.argv) > 1 else '/home/agent/seallink-spec-d25-cold-1fd89b-p2'
sys.path.insert(0, os.path.join(C, 'tools'))
try:
    import build_security_suite as b
    import build_refusal_matrix as rm
    import build_boundary_suite as bb
    import seallink_ref as sl
    import seallink_verifier as sv
except Exception as e:  # pragma: no cover
    print('RESULT: ERROR import', e); sys.exit(2)

S3 = os.path.join(C, 'vectors', 'security-conformance-03-grants-sessions-modules.json')
CID = 'bnd-delegation-exact-ordinal-upper-and-window-bounds-admit'

def build(pool_max='10', parent_quota=None):
    """Verbatim copy of build_boundary_suite.py §3n with two knobs."""
    _h32, _kp, _spk_hex = bb._h32, bb._kp, bb._spk_hex
    GENESIS_MAIN = bb.GENESIS_MAIN
    fx_rr = rm._base_invocation_fixture()
    orig_itx_h = fx_rr['chain']['txs'][fx_rr['invocation']['payload']['proof_path'][0]['issuance_txid']]['confirmed_height']
    fx_d = rm._base_invocation_fixture()
    exec_wire_d = fx_d['invocation']['payload']['executor']
    del_k, cseal_k, row_k, child_rcpt = _kp('bd-del'), _kp('bd-cseal'), _kp('bd-row'), _kp('bd-crcpt')
    row_pol = {'kind': 'key', 'pk': row_k['comp']}
    cseal_pol = {'kind': 'key', 'pk': cseal_k['comp']}
    row_tx = _h32('bd-row-tx'); cseal_tx = _h32('bd-cseal-tx')
    pg_p = copy.deepcopy(fx_d['bundle']['grants'][0]['payload'])
    pg_p['not_before_height'] = 749991
    pg_p['not_after_height'] = 760000
    if parent_quota is not None:  # knob 2: fund the parent capability
        pg_p['capabilities'][0]['quotas'] = [{'kind': 'seallink/count', 'max': str(parent_quota), 'resource': 'mail/read', 'unit': 'calls', 'window': 'term'}]
    pg_p['delegate'] = {
        'child_seal_key': cseal_k['comp'],
        'groups': [{
            'ranges': [{'count': 2, 'first': 0, 'script_policy': row_pol, 'txid': row_tx}],
            'template': {
                'capabilities': [{'action': 'mail/read', 'quotas': [{'kind': 'seallink/count', 'max': '5', 'resource': 'mail/read', 'unit': 'calls', 'window': 'term'}], 'target': 'mailbox:id/alice:work', 'where': {'folder': {'in': ['Invoices']}}}],
                'executor': exec_wire_d, 'notary_mode': 'none', 'recipient_rule': {'key': child_rcpt['xonly'], 'mode': 'exact_key'},
            },
        }],
        'key': del_k['xonly'],
        'pools': [{'kind': 'seallink/count', 'max': str(pool_max), 'resource': 'mail/read', 'unit': 'calls', 'window': 'term'}],  # knob 1
    }
    pg_env = sl.sign_envelope(pg_p, [fx_d['_keys']['alice_gr']['sk']])
    pg_id = sl.object_id(pg_p)
    pitx = _h32('bd-pitx')
    cg_p = {
        'capabilities': [{'action': 'mail/read', 'quotas': [{'kind': 'seallink/count', 'max': '5', 'resource': 'mail/read', 'unit': 'calls', 'window': 'term'}], 'target': 'mailbox:id/alice:work', 'where': {'folder': {'in': ['Invoices']}}}],
        'executor': exec_wire_d, 'genesis': GENESIS_MAIN, 'network': 'main',
        'not_after_height': 760000, 'not_before_height': 749991,
        'parent': {'grant_id': pg_id, 'ordinal': 2},
        'recent_block': pg_p['recent_block'],
        'recipient': {'key': child_rcpt['xonly'], 'mode': 'key'},
        'revocation': {'construction': 'W', 'kind': 'revocable', 'mode': 'seal', 'seal': {'script_policy': cseal_pol, 'txid': cseal_tx, 'vout': 0}},
        'type': 'seallink-grant/1',
    }
    cg_env = sl.sign_envelope(cg_p, [del_k['sk']])
    cg_id = sl.object_id(cg_p)
    citx = _h32('bd-citx')
    fx_d['chain']['txs'].pop(fx_d['invocation']['payload']['proof_path'][0]['issuance_txid'], None)
    fx_d['chain']['txs'][pg_p['revocation']['seal']['txid']]['outputs']['1']['spent_by_txid'] = pitx
    fx_d['chain']['txs'][row_tx] = {'confirmed_height': 749900, 'outputs': {'0': {'script_pubkey_hex': _spk_hex(row_pol)}, '1': {'script_pubkey_hex': _spk_hex(row_pol), 'spent_by_txid': citx}}}
    fx_d['chain']['txs'][cseal_tx] = {'confirmed_height': 749900, 'inputs': [sv.make_segwit_input(_h32('bd-csf'), 0)], 'outputs': {'0': {'script_pubkey_hex': _spk_hex(cseal_pol)}, '1': {'script_pubkey_hex': _spk_hex(cseal_pol), 'spent_by_txid': citx}}}
    fx_d['chain']['txs'][pitx] = {'confirmed_height': orig_itx_h, 'inputs': [rm.make_policy_input(pg_p['revocation']['seal']['txid'], 1, fx_d['_alice_owner_pol'])], 'opreturn_hex': sl.encode_opreturn(0x01, sl.signing_digest({'genesis': GENESIS_MAIN, 'grant_content_addr': sl.content_addr(pg_env), 'grant_id': pg_id, 'type': 'seallink-issuance/1'}).hex()).hex(), 'outputs': {}}
    fx_d['chain']['txs'][citx] = {'confirmed_height': orig_itx_h, 'inputs': [rm.make_policy_input(row_tx, 1, row_pol), rm.make_policy_input(cseal_tx, 1, cseal_pol)], 'opreturn_hex': sl.encode_opreturn(0x01, sl.signing_digest({'genesis': GENESIS_MAIN, 'grant_content_addr': sl.content_addr(cg_env), 'grant_id': cg_id, 'type': 'seallink-issuance/1'}).hex()).hex(), 'outputs': {}}
    inv_d = sl.sign_envelope({**fx_d['invocation']['payload'], 'nonce': _h32('bd-inv'), 'proof_path': [{'grant_id': pg_id, 'issuance_txid': pitx}, {'grant_id': cg_id, 'issuance_txid': citx}]}, [child_rcpt['sk']])
    inputs = {'invocation': inv_d, 'bundle': {**fx_d['bundle'], 'grants': [pg_env, cg_env]}, 'chain': fx_d['chain'], 'journal': {'journal_id': _h32('bd-j')}, 'executor_cfg': fx_d['executor_cfg'], 'actual_message_meta': {'folder': 'Invoices'}}
    # Same post-processing as build_security_suite.add() for an ADMIT row (chain physics normalisation)
    clean = rm._strip_private(inputs)
    rm.normalize_chain_fixture(clean['chain'], preserve_orphan_txids=(), preserve_missing_block_time_txids=(), preserve_bad_witness_txids=(),
                               wire_context=clean, upgrade_witness_w=True, strip_bare_opreturn=True, preserve_blocks_integrity=False)
    return {'id': CID + f'#pool={pool_max},parent_quota={parent_quota}', 'module': 'core', 'runner': 'invocation', 'inputs': clean}

ORIG_R85 = sl.check_whole_parent_budget_r85

def literal_r85(delegate, parent_capabilities=None):
    """SPEC-06:105 read literally: pool_max(q) <= sum_{matched pcap carrying q} int(pcap.q.max), empty sum = 0."""
    ok, det = ORIG_R85(delegate, parent_capabilities=parent_capabilities)
    if not ok or parent_capabilities is None:
        return ok, det
    tcaps = [t for g in delegate['groups'] for t in g['template']['capabilities']]
    matched = [p for p in parent_capabilities if any(sl.capability_narrows(t, p) for t in tcaps)]
    for q in delegate.get('pools', []):
        key = (q['kind'], q['resource'], q['unit'], q['window'])
        s = sum(int(pq['max']) for p in matched for pq in p.get('quotas', []) if (pq['kind'], pq['resource'], pq['unit'], pq['window']) == key)
        if int(q['max']) > s:
            return False, {}
    return True, det

def run(case, literal=False):
    sl.check_whole_parent_budget_r85 = literal_r85 if literal else ORIG_R85
    try:
        return b.execute_security_case(case)
    finally:
        sl.check_whole_parent_budget_r85 = ORIG_R85

def main():
    d = json.load(open(S3))
    pub = next(c for c in d['cases'] if c['id'] == CID)
    line = next(i for i, ln in enumerate(open(S3), 1) if f'"id":"{CID}"' in ln.replace(' ', ''))
    print(f'[1] published S3:{line} {CID}: module={pub["module"]} expected={pub["expected_verdict"]}/{pub["expected_refusal"]}')
    root = pub['inputs']['bundle']['grants'][0]['payload']
    print('    root capabilities:', json.dumps(root['capabilities']))
    print('    root delegate.pools:', json.dumps(root['delegate']['pools']))
    r_pub = run(pub); r_pub_lit = run(pub, literal=True)
    print('    reference                      ->', r_pub)
    print('    text-literal R8.5 (empty sum=0) ->', r_pub_lit, ' (= Go/Rust peers)')
    re_built = build()
    same = sl.jcs_encode(re_built['inputs']) == sl.jcs_encode(pub['inputs'])
    print(f'[2] generator rebuild (pool=10, parent unquoted) byte-identical to published inputs: {same}')
    print('[3] probes (full case, re-signed, re-anchored):')
    probes = [('10', None), ('1000', None), (str(2**53 - 1), None), (str(2**64 - 1), None), ('10', 9), ('10', 10), ('1000', 10)]
    res = {}
    for pm, pq in probes:
        cs = build(pm, pq)
        r = run(cs); rl = run(cs, literal=True)
        res[(pm, pq)] = (r, rl)
        print(f'    pool_max={pm:>20} parent_quota={str(pq):>4}  reference={r}  text-literal={rl}')
    # helper level: what the reference's _pool_ok_against does with no covering parent quota
    print('[4] helper-level check_whole_parent_budget_r85(root.delegate, root.capabilities):')
    for pm in ('10', '1000', str(2**64 - 1)):
        dl = copy.deepcopy(root['delegate']); dl['pools'][0]['max'] = pm
        print(f'    pool_max={pm:>20} -> {ORIG_R85(dl, parent_capabilities=root["capabilities"])[0]}')
    src = inspect.getsource(ORIG_R85)
    m = re.search(r'js_kru = .*?\n(.*?)\n\s+return True\n', src, re.S)
    print('    unstated branch in tools/seallink_ref.py::_pool_ok_against: no matched pcap carries (kind,resource,unit) -> `return True` (pool unbounded):', bool(m))
    print('[5] every canonical row with a delegating grant, reference vs text-literal R8.5:')
    flips = []; n = 0
    for f in ('security-conformance-01-wire-identity-origin.json', 'security-conformance-02-logs-contracts-spv.json', 'security-conformance-03-grants-sessions-modules.json'):
        lines = {}
        for i, ln in enumerate(open(os.path.join(C, 'vectors', f)), 1):
            mm = re.search(r'"id":\s*"([^"]+)"', ln)
            if mm and mm.group(1) not in lines: lines[mm.group(1)] = i
        dd = json.load(open(os.path.join(C, 'vectors', f)))
        for c in dd['cases']:
            if '"delegate"' not in json.dumps(c['inputs']):
                continue
            n += 1
            a = run(c); l = run(c, literal=True)
            if a != l:
                flips.append((f[:22], lines.get(c['id']), c['id'], c['expected_verdict'], c['expected_refusal'], a, l))
    mx = json.load(open(os.path.join(C, 'vectors', 'refusal-coverage-matrix.json')))
    for i, c in enumerate(mx['cases']):
        if '"delegate"' not in json.dumps(c['inputs']):
            continue
        n += 1
        sl.check_whole_parent_budget_r85 = ORIG_R85; a = rm.execute_matrix_case(c)
        sl.check_whole_parent_budget_r85 = literal_r85
        try:
            l = rm.execute_matrix_case(c)
        finally:
            sl.check_whole_parent_budget_r85 = ORIG_R85
        if a != l:
            flips.append(('matrix', i, c['code'], 'REFUSE', c['expected_refusal'], a, l))
    print(f'    rows with a delegating grant executed: {n}; rows whose outcome differs under text-literal R8.5: {len(flips)}')
    for x in flips:
        print('     ', x)
    confirmed = (r_pub == ('ADMIT', None) and r_pub_lit == ('REFUSE', 'GRANT_CHILD_WIDER') and same
                 and all(res[(p, None)][0] == ('ADMIT', None) for p in ('10', '1000', str(2**53 - 1), str(2**64 - 1)))
                 and res[('10', 9)][0][1] == 'GRANT_CHILD_WIDER' and res[('10', 10)] == (('ADMIT', None), ('ADMIT', None))
                 and len(flips) == 1 and flips[0][2] == CID)
    if confirmed:
        print('RESULT: CONFIRMED S3:79 ADMITs only via an unstated R8.5 rule (no covering parent quota => pool unbounded, any pool up to 2^64-1 admits); '
              'SPEC-06:105 read literally (empty sum) refuses GRANT_CHILD_WIDER like Go+Rust; S3:79 is the only canonical row pinning that rule')
        sys.exit(0)
    print('RESULT: NOT-CONFIRMED expectations did not hold'); sys.exit(1)

if __name__ == '__main__':
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        import traceback; traceback.print_exc(); print('RESULT: ERROR', e); sys.exit(2)
