#!/usr/bin/env python3
"""Slice C (draft.23) prior L-17 regression: seallink-contract/1 with parties[2..32] holding ThresholdPolicy signing
policies vs the 65,536 B max_bytes (registry/object-types.json, SPEC-05:24). Minimal schema-valid contracts (1 clause
commitment, short role/party_id, no name_pin) -> the largest party count that fits for 1/16/32-key policies.
RESULT: CONFIRMED iff 32 parties with 32-key signing policies cannot fit (a configuration the schema allows)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import schema_errors, size, hex64, threshold_policy, OBJECT_TYPES  # noqa: E402
CAP = OBJECT_TYPES['seallink-contract/1']['max_bytes']

def contract(nparties, nkeys):
    parties = [{'party_id': 'p%02d' % i, 'role': 'party', 'signing_policy': threshold_policy('party-%d' % i, nkeys)}
               for i in range(nparties)]
    return {'payload': {'type': 'seallink-contract/1', 'network': 'main', 'genesis': hex64('genesis'), 'profile': 'p',
                        'contract_salt': hex64('salt'), 'parties': parties, 'window': {'not_before_height': 1},
                        'clause_commitments': [hex64('clause')]},
            'signatures': {'policy': {'m': 1, 'pks': [hex64('x')]}, 'sigs': []}}

res = {}
for nkeys in (1, 16, 32):
    best = None
    for n in range(2, 33):
        c = contract(n, nkeys)
        if size(c['payload']) <= CAP:
            best = n
    c32 = contract(32, nkeys)['payload']
    errs = schema_errors(c32, target='schemas/contract.schema.json#/$defs/Contract')
    res[nkeys] = (best, size(c32))
    print('signing_policy %2d keys: 32-party payload = %6d B (cap %d, schema_errors on payload=%d); max parties that fit = %s'
          % (nkeys, size(c32), CAP, len(errs), best))
ok = res[32][1] > CAP
print('RESULT: %s -- 32 parties x 32-key policies = %d B > %d B (max %s parties fit)' % (
    'CONFIRMED' if ok else 'NOT-CONFIRMED', res[32][1], CAP, res[32][0]))
sys.exit(0 if ok else 1)
