#!/usr/bin/env python3
"""Verified-clean check: every JournalSeed in the 3 security shards + refusal matrix validates against the closed
runner-contract JournalSeed schema; shows the schema accepts BOTH nonces encodings ({scope: nonce} and {nonce: x}).
Usage: check_journalseed_schema.py [checkout]"""
import json,sys,glob
C=sys.argv[1] if len(sys.argv)>1 else "/home/agent/seallink-spec-d25-cold-1fd89b-p1"
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
reg=Registry()
for f in sorted(glob.glob(C+'/schemas/*.json'))+sorted(glob.glob(C+'/conformance/schemas/*.json')):
    s=json.load(open(f)); 
    if '$id' in s: reg=reg.with_resource(s['$id'],Resource.from_contents(s))
rc=json.load(open(C+'/schemas/runner-contract.schema.json'))
v=Draft202012Validator({'$ref':rc['$id']+'#/$defs/JournalSeed'},registry=reg)
def seeds(o):
    if isinstance(o,dict):
        for k,x in o.items():
            if k=='journal' and isinstance(x,dict): yield x
            yield from seeds(x)
    elif isinstance(o,list):
        for x in o: yield from seeds(x)
tot=bad=0; nonce_seeds=0
for f in ['security-conformance-01-wire-identity-origin','security-conformance-02-logs-contracts-spv','security-conformance-03-grants-sessions-modules','refusal-coverage-matrix']:
    d=json.load(open(f'{C}/vectors/{f}.json'))
    for c in d['cases']:
        for s in seeds(c.get('inputs',{})):
            tot+=1
            if s.get('nonces'): nonce_seeds+=1
            e=next(v.iter_errors(s),None)
            if e is not None:
                bad+=1
                if bad<4: print('BAD',c.get('id',c.get('code')),e.message[:150])
print(f'JournalSeeds: {tot}; schema-invalid: {bad}; with non-empty nonces: {nonce_seeds}')
# would {"auth": nonce} validate?
print('{"auth": <hex64>} as nonces valid:', not list(v.iter_errors({'journal_id':'a'*64,'nonces':{'auth':'b'*64}})))
print('{<hex64>: <hex64>} as nonces valid:', not list(v.iter_errors({'journal_id':'a'*64,'nonces':{'c'*64:'b'*64}})))
