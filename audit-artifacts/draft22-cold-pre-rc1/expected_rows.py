#!/usr/bin/env python3
"""Project expected rows from published fixtures and RUNNERS sections 5–7.
This integrity check does not execute the SealLink verifier, or supply any
of the independent-implementation gate evidence. Run at the repository root.
"""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path


def outcome(item):
    return item.get('expected_verdict', 'PASS'), item.get('expected_refusal') or ''


def direct(section, item, default='PASS'):
    code = item.get('expected_refusal', '')
    return f"{section}#{item['id']}", ('REFUSE' if code else default), code


def constraints(suite):
    for key, items in suite.items():
        if isinstance(items, list):
            for item in items:
                if key == 'predicate_narrowing' and not item['expected']:
                    yield key + '#' + item['id'], 'REFUSE', 'GRANT_CHILD_WIDER'
                else:
                    verdict = 'FAIL' if key == 'predicate_matches' and not item['expected'] else 'PASS'
                    yield direct(key, item, verdict)


def ledger(suite):
    for key, items in suite.items():
        if isinstance(items, list):
            for item in items:
                yield direct(key, item)
    for name, items in suite['namecoin_prefix_scripts'].items():
        for item in items:
            yield direct('namecoin_prefix_scripts.' + name, item)
    for item in suite['namecoin_consensus_retargets']['mainnet_archival']:
        yield 'namecoin_consensus_retargets#' + str(item['height']), 'PASS', ''
    for name in ['root'] + [f'proof-{i}' for i in range(len(suite['merkle_batch_0x02']['proofs']))]:
        yield 'merkle_batch_0x02#' + name, 'PASS', ''
    yield 'merkle_batch_0x02#negative_tampered_proof', 'REFUSE', 'CHAIN_FRAME_INVALID'


def wire(suite):
    for key in ('jcs_positive', 'jcs_negative', 'jcs_html_escaping_goldens'):
        for item in suite[key]:
            yield direct(key, item)
    for key in ('clause_commitment', 'claim_obj_golden'):
        yield key + '#0', 'PASS', ''
    for key in ('2of3_ab', '2of3_ac'):
        yield 'three_hashes_and_signatureset#' + key, 'PASS', ''
    for item in suite['three_hashes_and_signatureset']['negative_signaturesets']:
        yield direct('negative_signaturesets', item)
    for key in sorted(suite['device_signature_algorithms'].keys() - {'rule'}):
        yield 'device_signature_algorithms#' + key, 'PASS', ''
    for key in ('ed25519_speccheck', 'fido2_wire_checks', 'rfc9162_consistency_proofs'):
        code = 'CHAIN_FRAME_INVALID' if key.startswith('rfc') else 'WIRE_SIGNATURE'
        for item in suite[key]:
            yield key + '#' + item['id'], *(('PASS', '') if item['expected_valid'] else ('REFUSE', code))
    for name in ['init'] + [x['id'] for x in suite['journal_commit_vectors']['steps']]:
        yield 'journal_commit_vectors#' + name, 'PASS', ''
    for key, value in suite['artifact_and_log_primitives'].items():
        prefix = 'artifact_and_log_primitives.' + key + '#'
        if key == 'rules':
            continue
        if key == 'log_entry_digests':
            for name in sorted(x for x in value if x.startswith('entry_')):
                yield prefix + name, 'PASS', ''
        elif key == 'x25519_low_order_rejects':
            for i in range(len(value)):
                yield prefix + str(i), 'REFUSE', 'WIRE_KEY'
        elif isinstance(value, list):
            for item in value:
                yield prefix + item['id'], 'PASS', ''
        else:
            code = {'auxpow_parent_is_auxpow_reject': 'TICKET_PROOF_INVALID',
                    'ed25519_mixed_order_R_reject': 'WIRE_SIGNATURE'}.get(key, '')
            yield prefix + '0', ('REFUSE' if code else 'PASS'), code


def trace_outcomes(suite):
    if 'steps' in suite:
        for step in suite['steps']:
            if 'expected_seal_refusal' in step:
                yield 'REFUSE', step['expected_seal_refusal']
            else:
                yield outcome(step)
    elif 'assent_verdicts' in suite:
        for item in suite['assent_verdicts']:
            yield outcome(item)
        yield outcome(suite['co_tenant_same_role_contract'])
        recovery = suite['name_recovery_positive_traces']
        for name, refusal in [('branch_a_timely_0x10_cancel_restores_b1', 'expected_cancelled_b2_refusal'),
                              ('branch_b_post_delay_recovery_promotes_b3', 'expected_superseded_b1_refusal')]:
            item = recovery[name]
            yield outcome(item)
            yield 'REFUSE', item[refusal]
    else:
        for key, step in sorted(suite['child_1_trace'].items()):
            if key.startswith('step_'):
                if 'expected_verdict_after_restart' in step:
                    yield step['expected_verdict_after_restart'], ''
                else:
                    yield outcome(step)
        yield outcome(suite['atomic_quota_rollback'])
        for key in ('first_observation_refusal', 'subsequent_request_refusal'):
            yield 'REFUSE', suite['child_2_issuer_revocation'][key]


def rows(path):
    suite = json.loads(path.read_bytes())
    dispatch = {'wire-jcs-and-hashes': wire, 'ledger-scripts-and-opreturn': ledger,
                'constraints-and-schemas': constraints}
    if path.stem in dispatch:
        yield from sorted(dispatch[path.stem](suite), key=lambda row: row[0].split('#')[0])
    elif path.stem.startswith('trace-'):
        for index, (verdict, code) in enumerate(trace_outcomes(suite), 1):
            yield path.stem[:8] + '#step-' + str(index), verdict, code
    else:
        for case in suite['cases']:
            if 'code' in case:
                yield case['code'], 'REFUSE', case['expected_refusal']
            else:
                yield case['id'], *outcome(case)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='Optional projected fixture stream')
    args = parser.parse_args()
    stream = bytearray()
    totals = Counter()
    registry = json.loads(Path('registry/refusal-codes.json').read_bytes())
    codes = {entry['code'] for entry in registry['codes']}
    for path in sorted(Path('vectors').glob('*.json')):
        seen = set()
        for identifier, verdict, code in rows(path):
            assert identifier not in seen and (verdict == 'REFUSE') == bool(code), (identifier, verdict, code)
            assert not code or code in codes, (identifier, code)
            seen.add(identifier)
            record = dict(suite=path.name, id=identifier, verdict=verdict, refusal_code=code, ok=True)
            stream += json.dumps(record, sort_keys=True, separators=(',', ':')).encode() + b'\n'
        if path.stem == 'refusal-coverage-matrix':
            assert seen == codes
        totals[path.name] = len(seen)
    if args.output:
        args.output.write_bytes(stream)
    print(json.dumps(totals, indent=2), '\nrows', sum(totals.values()), 'sha256', sha256(stream).hexdigest())
