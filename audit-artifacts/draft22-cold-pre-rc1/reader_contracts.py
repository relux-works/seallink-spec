#!/usr/bin/env python3
"""Inspect the published reader corpus. No verifier source or outputs are inputs."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re


def read(path):
    return json.loads(Path(path).read_bytes())


def jcs(obj):
    # Inputs in this audit use ASCII keys and values, integers, and booleans.
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def keys(text):
    return set(re.findall(r'`([a-z0-9_]+)`', text))


def branches(definition):
    return {x['if']['properties']['runner']['const']: x['then']['properties']['inputs']
            for x in definition['allOf'] if 'runner' in x.get('if', {}).get('properties', {})}


def required_keys(runner, field, suite):
    if ' or ' in field:
        if runner == 'opreturn_decode':
            return {'script_hex' if suite == 'Matrix' else 'script_pubkey_hex'}
        assert runner == 'notary_act'
        return {'chain', 'notary_act', 'log_ctx'} if suite == 'Matrix' else {'chain', 'notary'}
    base, *extra = field.split('*(+')
    return keys(base) | (keys(extra[0]) if extra and suite == 'Matrix' else set())


def check_runners(defs, doc, data):
    schemas = {s: branches(defs[s + 'Case']) for s in ('Matrix', 'Security')}
    fourth = doc.split('## 4. Runner Execution Contracts')[1].split('## 5. Direct')[0]
    mapped = {s: set() for s in schemas}
    suite_optional_drift = {}
    for line in fourth.splitlines():
        if not line.startswith('| `'):
            continue
        _, col, scope, required, optional, _ = line.split('|', 5)
        runner = col.strip(' `')
        suites = list(schemas) if scope.strip() == 'Both' else [scope.strip()]
        combined = set()
        for suite in suites:
            schema = schemas[suite][runner]
            mapped[suite].add(runner)
            actual = set(schema['properties'])
            combined |= actual
            assert required_keys(runner, required, suite) == set(schema.get('required', [])), (suite, runner)
            extra = keys(optional) - actual
            if extra:
                suite_optional_drift[f'{suite}.{runner}'] = sorted(extra)
        assert keys(required + optional) == combined, runner
    for suite, runners in schemas.items():
        assert mapped[suite] == set(runners)
        used = set()
        for c in data[suite]:
            name = c['runner']
            used.add(name)
            actual = set(c['inputs'])
            rule = runners[name]
            assert set(rule.get('required', [])) <= actual <= set(rule['properties'])
        assert used == mapped[suite]
    print('runner counts', {s: len(r) for s, r in mapped.items()})
    print('required key differences 0; per-runner union differences 0')
    print('per-suite unqualified optional keys absent from that schema',
          sum(map(len, suite_optional_drift.values())), json.dumps(suite_optional_drift, sort_keys=True))


def normalize(node, filename):
    if isinstance(node, dict):
        return {k: normalize(v, filename) for k, v in node.items() if k != 'description'}
    if isinstance(node, list):
        return [normalize(value, filename) for value in node]
    if isinstance(node, str) and node.startswith('#/$defs/'):
        return filename + node
    return node


def walk_dict(obj):
    if isinstance(obj, dict):
        yield obj
        for value in obj.values():
            yield from walk_dict(value)
    if isinstance(obj, list):
        for value in obj:
            yield from walk_dict(value)


def check_shapes(defs, docs, cases):
    wi = 'invocation.schema.json'
    full = read('schemas/' + wi)['$defs']['JournalEntry']['oneOf']
    shorthand = defs['JournalEntryShorthand']['oneOf']
    positive = read('schemas/common.schema.json')['$defs']['PositiveUint53']
    assert positive['minimum'] == 1
    assert all(branch['properties']['pos']['$ref'].endswith('/PositiveUint53') for branch in full)
    assert all(not b['additionalProperties'] for b in full + shorthand)
    bodies = lambda seq, filename: {b['properties']['kind']['const']: normalize(b['properties']['body'], filename)
                                    for b in seq}
    assert bodies(full, wi) == bodies(shorthand, 'runner-contract.schema.json')
    print('identical kind-discriminated journal bodies', len(full), 'positive positions', len(full))
    for name, start, end in [('JournalSeed', '- **`JournalSeed`', '- **`LogCtx`'),
                             ('LogCtx', '- **`LogCtx`', '- **`Bundle`'),
                             ('ExecutorCfg', '- **`ExecutorCfg`', '- **Journal write fault')]:
        section = docs.split(start)[1].split(end)[0]
        missing = [k for k in defs[name]['properties'] if not re.search(r'\b' + re.escape(k) + r'\b', section)]
        assert not missing, (name, missing)
        assert defs[name]['additionalProperties'] is False
        print(name, len(defs[name]['properties']), 'fields named in §2.2')
    p = defs['ExecutorCfg']['properties']
    assert p['trusted_epoch_anchor']['$ref'] == 'log.schema.json#/$defs/TrustedEpochAnchor'
    print('ExecutorCfg.actions schema type', p['actions']['type'])
    scopes = Counter()
    for case in cases:
        for node in walk_dict(case['inputs']):
            for key in ('journal', 'executor_cfg', 'log_ctx', 'chain'):
                if isinstance(node.get(key), dict):
                    scopes[key] += 1
    print('named objects in matrix/security inputs', dict(scopes))
    t = read('conformance/schemas/chainview.schema.json')['$defs']
    snapshot = t['ChainViewSnapshot']
    assert snapshot['additionalProperties'] is False
    print('ChainViewSnapshot properties/required', len(snapshot['properties']), len(snapshot['required']))
    refs = set(defs['JournalSeed']['properties']['initial_entries']['items']['oneOf'][i]['$ref'] for i in (0,1))
    assert refs == {'#/$defs/JournalEntryShorthand', 'invocation.schema.json#/$defs/JournalEntry'}
    gap = next(x for x in cases if x.get('id') == 'branch-continuity-pos-gap')
    print('journal header-only position/entry count/outcome', gap['inputs']['journal']['pos'],
          len(gap['inputs']['journal'].get('initial_entries', [])), gap['expected_refusal'])


def check_trace_and_claim():
    wire = read('vectors/wire-jcs-and-hashes.json')
    claim = wire['claim_obj_golden']
    assert jcs(claim['claim_obj']) == claim['canonical_jcs'].encode()
    assert sha256(jcs(claim['claim_obj'])).hexdigest() == claim['object_id']
    trace = read('vectors/trace-02-guardian-succession-assent.json')
    recovery = trace['name_recovery_positive_traces']
    for branch, active in [('branch_a_timely_0x10_cancel_restores_b1', trace['name_binding']),
                           ('branch_b_post_delay_recovery_promotes_b3', recovery['candidate_b3'])]:
        item = recovery[branch]
        assert item['expected_active_binding_id'] == sha256(jcs(active['object'])).hexdigest()
        seal = item['expected_active_recovery_seal']
        tx = item['chain_state']['txs'][seal['txid']]
        assert str(seal['vout']) in tx['outputs']
        assert item['chain_state']['blocks'][tx['block_hash']] == tx['confirmed_height']
        assert item['expected_verdict'] == 'ADMIT_WARD'
    print('claim JCS & SHA-256 OK; trace-02 pinned branch IDs, confirmed seal coordinates and verdicts OK')


def check_attestation():
    doc = Path('CONFORMANCE.md').read_text().split('### 4.1')[1]
    manifest = read('conformance/schemas/independent-verification.schema.json')['$defs']
    sample = doc.split('- Signed payload')[1].split('```json\n')[1].splitlines()[0].strip()
    fields = json.loads(sample)
    assert sample.encode() == jcs(fields)
    assert sha256(sample.encode() + b'\n').hexdigest() in doc
    local = set(manifest['ImplementerAttestation']['required']) - {'attestation_principal', 'attestation_sig'}
    common = set(manifest['IndependentVerificationManifest']['required']) - {'implementations','vector_suite_sha256'}
    assert set(fields) == local | common and len(fields) == 11
    print('attestation golden 11 fields; hash', sha256(sample.encode() + b'\n').hexdigest())


if __name__ == '__main__':
    defs = read('schemas/runner-contract.schema.json')['$defs']
    doc = Path('vectors/RUNNERS.md').read_text()
    data = {suite: read('vectors/' + name + '.json')['cases'] for suite, name in
            [('Matrix', 'refusal-coverage-matrix'), ('Security', 'security-conformance')]}
    check_runners(defs, doc, data)
    check_shapes(defs, doc, data['Security'] + data['Matrix'])
    check_trace_and_claim()
    check_attestation()
