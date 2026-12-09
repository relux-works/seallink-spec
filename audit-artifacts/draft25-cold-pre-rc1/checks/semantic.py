"""Independent, explicit subset of RUNNERS §§4–5. Never infer a decision from labels."""
from pathlib import Path
import json,sys,re,hashlib,collections
from referencing import Registry, Resource
from jsonschema import Draft202012Validator
w=Path(sys.argv[1]);out=Path(sys.argv[2])
def data(p):return json.loads((w/p).read_bytes())
def sha(b):return hashlib.sha256(b).digest()
def tag(t,b):return sha(sha(t.encode())*2+b)
def jcs(x):
    def order(v):
        if isinstance(v,dict):return {k:order(v[k]) for k in sorted(v,key=lambda s:s.encode('utf-16be','surrogatepass'))}
        if isinstance(v,list):return list(map(order,v))
        return v
    return json.dumps(order(x),separators=(',',':'),ensure_ascii=False).encode()
schemas={p.relative_to(w).as_posix():json.loads(p.read_bytes()) for dr in ('schemas','conformance/schemas') for p in (w/dr).glob('*.schema.json')}
reg=Registry().with_resources((v['$id'],Resource.from_contents(v)) for v in schemas.values())
def valid(s,x):
    p,sep,frag=s.partition('#'); uri=schemas[p]['$id']+sep+frag
    return Draft202012Validator({'$ref':uri},registry=reg).is_valid(x)
objects={x['type']:x for x in data('registry/object-types.json')['types']}
rows=[]
def record(s,i,av,ac,ev,ec):
    rows.append({'suite':s,'id':i,'verdict':av,'refusal_code':ac,'ok':(av,ac)==(ev,ec),'expected':[ev,ec]})
def predicate(p,a):
    (o,v),=p.items()
    u=lambda x:type(x) is str and bool(re.fullmatch(r'0|[1-9][0-9]{0,19}',x)) and int(x)<=2**64-1
    n=type(a) is int and 0<=a<=2**53-1
    if o=='eq':return type(v) in (str,bool) and (type(a) is type(v) and a==v or n and u(v) and a==int(v))
    if o in ('in','not_in'):
        if not (isinstance(v,list) and 1<=len(v)<=256 and all(type(t) is str for t in v) and sorted(set(v),key=lambda s:s.encode('utf-16-be'))==v and (type(a) is str or n)):return False
        return (a in v if type(a) is str else str(a) in v)==(o=='in')
    if o in ('suffix','prefix'):return type(a) is str and type(v) is str and bool(v) and (a.endswith(v) if o=='suffix' else a.startswith(v))
    if o=='hash_eq':return type(a) is str and sha(a.encode()).hex()==v
    if o=='range':return isinstance(v,list) and len(v)==2 and all(u(t) for t in v) and (u(a) or n) and int(v[0])<=int(a)<=int(v[1])
    return False
def narrows(p,c):
    (op,v),=p.items();(oc,t),=c.items()
    if oc=='eq':return type(t) in (str,bool) and op!='hash_eq' and predicate(p,t)
    if oc=='in':return op in ('in','not_in','suffix','prefix','range') and all(predicate(p,i) for i in t)
    if op!=oc:return False
    if op=='not_in':return set(v)<=set(t)
    if op=='range':return all(predicate(p,i) for i in t) and int(t[0])<=int(t[1])
    if op in ('suffix','prefix'):return predicate(p,t)
    if op=='hash_eq':return v==t
    return False
s='constraints-and-schemas.json';c=data('vectors/'+s)
for k in ('negative_schema_fixtures','negative_chainview_schema_fixtures'):
    for x in c[k]:
        v=valid(x['schema'],x['object'])
        ac='' if v else ('WIRE_MEMBER' if k=='negative_schema_fixtures' else 'CHAIN_UNHEALTHY')
        record(s,k+'#'+x['id'],'PASS' if v else 'REFUSE',ac,'REFUSE',x['expected_refusal'])
for k in ('predicate_matches','predicate_narrowing'):
    for x in c[k]:
        b=predicate(x['pred'],x['arg']) if k=='predicate_matches' else narrows(x['parent'],x['child'])
        neg=('FAIL','') if k=='predicate_matches' else ('REFUSE','GRANT_CHILD_WIDER')
        record(s,k+'#'+x['id'],*(('PASS','') if b else neg),*(('PASS','') if x['expected'] else neg))
s='ledger-scripts-and-opreturn.json';l=data('vectors/'+s)
for x in l['cast_to_bool_checks']:
    by=bytes.fromhex(x['item_hex']); actual=bool(any(by[:-1]) or (by and by[-1] not in (0,128)))
    record(s,'cast_to_bool_checks#'+x['id'],'PASS' if actual==x['expected_bool'] else 'FAIL','','PASS','')
num_re=re.compile(r'-?(0|[1-9][0-9]*)(\.[0-9]+)?([Ee][+-]?[0-9]+)?\Z')
token=re.compile(r'"(?:\\.|[^"\\])*"|[0-9+\-.eE]+')
class Num(str):pass
def wire(b,allow_clause=True):
    if len(b)>4194304:return 'WIRE_SIZE',None
    if not b.startswith(b'{') or b[-1:] in b' \r\t\n':return 'WIRE_JSON',None
    try:s=b.decode()
    except UnicodeError:return 'WIRE_JSON',None
    depth=0; instr=False; esc=False
    for ch in s:
        if instr:
            if esc:esc=False
            elif ch=='\\':esc=True
            elif ch=='"':instr=False
        elif ch=='"':instr=True
        elif ch in '[{':
            depth+=1
            if depth>16:return 'WIRE_SIZE',None
        elif ch in ']}':
            depth-=1
            if depth<0:break
    malformed=dup=False
    def fix(m):
        nonlocal malformed
        x=m.group(); start,end=m.span()
        if x[0]!='"' and start and s[start-1] in ':,[{ \r\n\t' and (end==len(s) or s[end] in ',}] \r\n\t') and re.search('[0-9]',x) and not num_re.fullmatch(x):
            malformed=True; return '0'
        return x
    def pairs(items):
        nonlocal dup
        d=dict(items); dup|=len(d)!=len(items);return d
    def error(_):raise ValueError()
    try:obj=json.loads(token.sub(fix,s),parse_int=Num,parse_float=Num,parse_constant=error,object_pairs_hook=pairs)
    except ValueError:return 'WIRE_JSON',None
    if dup:return 'WIRE_DUPLICATE',None
    issues=set(); shape=obj.get('payload',obj) if isinstance(obj,dict) else {}
    typ=shape.get('type') if isinstance(shape,dict) else None
    allow={('payload','terms_text') if 'payload' in obj else ('terms_text',)} if typ=='seallink-grant/1' else ({('payload','reason') if 'payload' in obj else ('reason',)} if typ=='seallink-termination/1' else ({('role',)} if 'payload' not in obj and typ=='seallink-card/1' else ({('text',)} if allow_clause and set(obj)<={'text','title','machine_terms'} else set())))
    def norm(x,path):
        if x is None:issues.add('WIRE_VALUE')
        if type(x) is Num:
            if not re.fullmatch(r'0|[1-9][0-9]{0,15}',x) or int(x)>2**53-1:issues.add('WIRE_NUMBER');return 0
            return int(x)
        if type(x) is dict:
            for k in x:norm(k,('member-name',))
            return {k:norm(v,path+(k,)) for k,v in x.items()}
        if type(x) is list:return [norm(v,path+(i,)) for i,v in enumerate(x)]
        if type(x) is str:
            for ch in x:
                n=ord(ch)
                if (n<32 and not(n==10 and path in allow)) or 127<=n<=159 or 0xd800<=n<=0xdfff or 0xfdd0<=n<=0xfdef or n&65535 in (65534,65535):issues.add('WIRE_STRING')
        return x
    o=norm(obj,())
    if malformed:issues.add('WIRE_NUMBER')
    for issue in ('WIRE_VALUE','WIRE_NUMBER','WIRE_STRING'):
        if issue in issues:return issue,None
    if jcs(o)!=b:return 'WIRE_NOT_CANONICAL',None
    return '',o
s='wire-jcs-and-hashes.json';raw=data('vectors/'+s)
for k in ('jcs_positive','jcs_negative'):
    for x in raw[k]:
        code,_=wire(bytes.fromhex(x['input_hex']) if 'input_hex' in x else x['input_utf8'].encode())
        record(s,k+'#'+x['id'],'REFUSE' if code else 'PASS',code,'REFUSE' if k=='jcs_negative' else 'PASS',x.get('expected_refusal',''))
def golden(k,ok):record(s,k,'PASS' if ok else 'FAIL','','PASS','')
for x in raw['jcs_html_escaping_goldens']:
    b=jcs(x['object']);golden('jcs_html_escaping_goldens#'+x['id'],b.decode()==x['canonical_jcs'] and x['object_id']==x['content_addr']==sha(b).hex())
x=raw['clause_commitment']; b=jcs(x['clause_obj']);golden('clause_commitment#0',b.hex()==x['clause_jcs_hex'] and tag('seallink-clause/1',bytes.fromhex(x['salt_hex'])+b).hex()==x['commitment_hex'])
x=raw['claim_obj_golden']; b=jcs(x['claim_obj']);golden('claim_obj_golden#0',b.decode()==x['canonical_jcs'] and sha(b).hex()==x['object_id'])
x=raw['journal_commit_vectors']; c=tag('seallink-journal-init/1',jcs({i:x[i] for i in ('genesis','journal_id','network')}))
golden('journal_commit_vectors#init',c.hex()==x['c0'])
for i in x['steps']:
    c=tag('seallink-journal-step/1',c+jcs(i['entry']));golden('journal_commit_vectors#'+i['id'],c.hex()==i['c_after'])
# Raw wire: derive deterministic terminal rejections from implemented initial stages only.
for s in ('refusal-coverage-matrix.json','security-conformance-01-wire-identity-origin.json'):
    for x in data('vectors/'+s)['cases']:
        if x['runner'] not in ('raw_wire','wire_raw'):continue
        a=x['inputs']; b=(bytes.fromhex(a.get('raw_hex') or a.get('raw_bytes_hex')) if ('raw_hex' in a or 'raw_bytes_hex' in a) else a['raw_bytes_utf8'].encode() if 'raw_bytes_utf8' in a else jcs(a['object']))
        code,o=wire(b,a.get('allow_untyped',False))
        if len(b)>a.get('max_wire_bytes',10**99) or len(b)>a.get('max_bytes',10**99):code='WIRE_SIZE'
        if not code and o is not None:
            payload=o.get('payload',o)
            if not isinstance(payload,dict):code='WIRE_MEMBER'
            else:
                typ=payload.get('type')
                if not isinstance(typ,str) or typ not in objects or a.get('expected_type',typ)!=typ:
                    if not a.get('allow_untyped'):code='WIRE_TYPE'
                else:
                    ob=objects[typ]; allowed=a.get('enabled_modules',['core',x['module']])
                    if len(b)>a.get('max_bytes_override',ob['max_bytes']):code='WIRE_SIZE'
                    elif ob['module'] not in allowed:code='ACTION_UNSUPPORTED'
                    elif not valid(ob['schema'],o):code='WIRE_MEMBER'
        if code:
            record(s,x.get('code',x.get('id')),'REFUSE',code,x.get('expected_verdict','REFUSE'),x.get('expected_refusal',x.get('code')))
out.write_text(''.join(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n' for r in rows))
print(json.dumps({'computed':len(rows),'matches':sum(r['ok'] for r in rows),'by_suite':collections.Counter(r['suite'] for r in rows),'exceptions_to_expected':[r for r in rows if not r['ok']]},indent=2))
