#!/usr/bin/env python3
"""Evaluate reader/fixture shape questions with offline JSON Schema resources."""
from copy import deepcopy
from importlib.metadata import version
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


def load(path):
    return json.loads(Path(path).read_bytes())


def validator(resources, schema, definition):
    return Draft202012Validator({'$ref': schema['$id'] + '#/$defs/' + definition}, registry=resources)


def check(label, rule, fixture, accepted):
    error = next(rule.iter_errors(fixture), None)
    assert (error is None) == accepted, (label, error)
    print(label, 'ACCEPT' if error is None else f'REJECT ({error.validator})')


if __name__ == '__main__':
    print('jsonschema', version('jsonschema'), 'referencing', version('referencing'))
    resources = Registry()
    for folder in ['schemas', 'conformance/schemas']:
        for path in Path(folder).glob('*.schema.json'):
            data = load(path)
            resources = resources.with_resource(data['$id'], Resource.from_contents(data))
    chain = load('conformance/schemas/chainview.schema.json')
    snapshot = validator(resources, chain, 'ChainViewSnapshot')
    negative_chainviews = load('vectors/constraints-and-schemas.json')['negative_chainview_schema_fixtures']
    for fixture in negative_chainviews:
        assert fixture['expected_refusal'] == 'CHAIN_UNHEALTHY'
        check(fixture['id'], snapshot, fixture['object'], False)
    print('declared invalid ChainViews rejected', len(negative_chainviews))

    runners = load('schemas/runner-contract.schema.json')
    matrix = load('vectors/refusal-coverage-matrix.json')['cases']
    security = load('vectors/security-conformance.json')['cases']
    for definition, cases, allowed in [('SecurityCase', security, True), ('MatrixCase', matrix, False)]:
        case = deepcopy(next(case for case in cases if case['runner'] == 'origin_status'))
        rule = validator(resources, runners, definition)
        check(definition + ' released case', rule, case, True)
        check(definition + ' released snapshot', snapshot, case['inputs']['chain'], True)
        case['inputs']['at_height'] = case['inputs']['chain']['tip_height']
        check(definition + ' + origin_status.at_height', rule, case, allowed)
    config = validator(resources, runners, 'ExecutorCfg')
    check('ExecutorCfg actions omitted', config, {}, True)
    check('ExecutorCfg actions array', config, {'actions': []}, True)
    check('ExecutorCfg actions null', config, {'actions': None}, False)
    witness = validator(resources, runners, 'ExternalWitness')
    check('ExternalWitness empty object', witness, {}, True)
    check('ExternalWitness alias fields alone', witness,
          {'witness_pos': 1, 'witness_commitment': '0' * 64}, True)
    check('LogCtx unknown key', validator(resources, runners, 'LogCtx'), {'unregistered': 1}, False)
    check('LogCtx orphan reorg proof', validator(resources, runners, 'LogCtx'),
          {'reorg_prev_consistency_proof': {'first': 1, 'second': 2, 'hashes': []}}, False)

    wi = load('schemas/invocation.schema.json')
    journal = validator(resources, runners, 'JournalSeed')
    steps = load('vectors/wire-jcs-and-hashes.json')['journal_commit_vectors']['steps']
    full = steps[0]['entry']
    check('journal full first entry', validator(resources, wi, 'JournalEntry'), full, True)
    for item in [full, {'kind': full['kind'], 'body': full['body']}]:
        label = 'full' if 'pos' in item else 'shorthand'
        value = {'journal_id': full['journal_id'], 'initial_entries': [deepcopy(item)]}
        check(label + ' seed', journal, value, True)
        value['initial_entries'][0]['body']['unregistered'] = 1
        check(label + ' seed with extra body property', journal, value, False)
    check('journal full pos 0', validator(resources, wi, 'JournalEntry'), dict(full, pos=0), False)

    anchor = validator(resources, runners, 'ExecutorCfg')
    tea = next(case['inputs']['trusted_epoch_anchor'] for case in security
               if case['expected_verdict'] == 'ADMIT' and 'trusted_epoch_anchor' in case['inputs'])
    check('ExecutorCfg published trusted_epoch_anchor', anchor, {'trusted_epoch_anchor': tea}, True)
