"""Data-only paired controls against the 17 pinned Draft 2020-12 schemas (no application imports)."""
import json,sys,copy
from pathlib import Path
from jsonschema import Draft202012Validator
from referencing import Registry,Resource
w=Path(sys.argv[1])
schemas={}
for d in ('schemas','conformance/schemas'):
    for path in (w/d).glob('*.schema.json'):
        doc=json.loads(path.read_bytes());Draft202012Validator.check_schema(doc);schemas[path.stem.split('.')[0]]=doc
reg=Registry().with_resources((v['$id'],Resource.from_contents(v)) for v in schemas.values())
def valid(s,n,x):
    return Draft202012Validator({'$ref':schemas[s]['$id']+'#/$defs/'+n},registry=reg).is_valid(x)
results={}
def check(label,s,n,x):results[label]=valid(s,n,x)
sh=next((w/'vectors').glob('security*02*')); cs=json.loads(sh.read_bytes())['cases']
names=json.loads((w/'conformance/floor.json').read_bytes())['required_vector_suites']
vd={k:'0'*64 for k in names}
check('exact_11_digests', 'independent-verification','VectorSuiteDigests',vd)
check('extra_12th_digest','independent-verification','VectorSuiteDigests',dict(vd,extra='0'*64))
check('missing_11th_digest','independent-verification','VectorSuiteDigests',{k:vd[k] for k in names[:-1]})
p=next(x['inputs']['fraud'] for x in cs if x['id']=='d11-fraud-mode4-seq1-bad-checkpoints-root-admit')
check('no_prev_seq1','log','LogFraudProof',p)
p=copy.deepcopy(p);p['cp_next']['payload']['seq']=2
check('no_prev_seq2','log','LogFraudProof',p)
cursor=next(x['inputs']['expected_cursor'] for x in cs if x['runner']=='tier2_name_history' and x['inputs'].get('expected_cursor'))
check('cursor_with_block_hash','profile-artifact','NameHistoryCursor',cursor)
check('cursor_without_block_hash','profile-artifact','NameHistoryCursor',{k:v for k,v in cursor.items() if k!='last_block_hash'})
hist=next(x for x in cs if x['runner']=='tier2_name_history')
for k,v in [('at_height',0),('at_height',-1),('expect_stopped_at_h_seg',None),('expect_stopped_at_h_seg',1),('expect_stopped_at_h_seg',-1)]:
    cc=copy.deepcopy(hist);cc['inputs'][k]=v
    check(f'{k}_{v}','runner-contract','SecurityCase',cc)
for n in (4294967294,4294967295):check(f'SealVout_{n}','common','SealVout',n)
assert schemas['common']['$defs']['Seal']['properties']['vout']['$ref']=='#/$defs/SealVout'
proof=None
def walk(x):
    if isinstance(x,dict):
        yield x
        for v in x.values():yield from walk(v)
    elif isinstance(x,list):
        for v in x:yield from walk(v)
for case in cs:
    for x in walk(case['inputs']):
        if set(x)>={'checkpoint','checkpoint_txid','batch_proof'} and valid('log','StateRecordInclusion',x):
            proof=x;break
    if proof:break
assert proof
for title,value in [('hex64','a'*64),('bad_hex','g'*64)]:
    check('inclusion_pred_root_'+title,'log','StateRecordInclusion',dict(proof,predecessor_terminal_denials_root=value))
row=dict(id='control',suite='constraints-and-schemas.json',verdict='PASS',ok=True,refusal_code='')
for nm,chg in [('direct_PASS',{}),('direct_ADMIT',dict(verdict='ADMIT')),('trace_PASS',dict(suite='trace-02-guardian-succession-assent.json')),('unknown_suite',dict(suite='unknown.json')),('REFUSE_without_code',dict(verdict='REFUSE')),('PASS_with_code',dict(refusal_code='WIRE_MEMBER')),('row_with_extra',dict(extra=True))]:
    check(nm,'runner-contract','CanonicalNdjsonRow',dict(row,**chg))
print(json.dumps({'validator':'Draft202012Validator, local-only registry','schemas':len(schemas),'accepted_by_schema':results},indent=2))
