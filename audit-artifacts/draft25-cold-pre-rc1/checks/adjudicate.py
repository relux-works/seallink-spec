"""Check the recorded raw_wire ADMIT as an independent ClauseObject; spec review after frozen blind results."""
import json,sys
from pathlib import Path
from jsonschema import Draft202012Validator
from referencing import Registry,Resource
w=Path(sys.argv[1])
docs=[json.loads(p.read_bytes()) for d in ['schemas','conformance/schemas'] for p in (w/d).glob('*.schema.json')]
reg=Registry().with_resources((v['$id'],Resource.from_contents(v)) for v in docs)
cid=next(v['$id'] for v in docs if v['$id'].endswith('/contract.schema.json'))
val=Draft202012Validator({'$ref':cid+'#/$defs/ClauseObject'},registry=reg)
vfile=next((w/'vectors').glob('security*01*')); case=next(x for x in json.loads(vfile.read_bytes())['cases'] if x['id']=='d25m-g-wire-untyped-clause-exact3-admit')
obj=json.loads(case['inputs']['raw_bytes_utf8'])
positive={k:v for k,v in obj.items() if k!='machine_terms'}
print(json.dumps({'fixture':case['id'],'expected_verdict':case['expected_verdict'],'top_level_type_present':'type' in obj,'payload_present':'payload' in obj,'validator':'Draft 2020-12: ClauseObject','golden_errors':[{'path':list(e.absolute_path),'validator':e.validator,'message':e.message} for e in val.iter_errors(obj)],'adjacent_control_dropping_optional_machine_terms_valid':val.is_valid(positive)},indent=2))
