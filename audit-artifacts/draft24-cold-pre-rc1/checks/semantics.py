"""Independent, partial semantic checks on tagged input, not a full implementation.
Run from allowlisted corpus, using pinned jsonschema and referencing. No network resolver.
"""
import json,re,hashlib,struct
from collections import Counter
from pathlib import Path
from jsonschema import Draft202012Validator as V
from referencing import Registry, Resource
from importlib.metadata import version
get=lambda p:json.loads(Path(p).read_bytes())
sha=lambda b:hashlib.sha256(b).digest()
def tag(name,b):
    t=sha(name.encode())
    return sha(t+t+b)
def jcs(x):
    def order(v):
        if isinstance(v,dict):return {k:order(v[k]) for k in sorted(v,key=lambda s:s.encode('utf-16be','surrogatepass'))}
        if isinstance(v,list):return [order(t) for t in v]
        return v
    return json.dumps(order(x),separators=(',',':'),ensure_ascii=False).encode()
hx=bytes.fromhex
sch={str(p):get(p) for d in ['schemas','conformance/schemas'] for p in Path(d).glob('*.schema.json')}
reg=Registry().with_resources((s['$id'],Resource.from_contents(s)) for s in sch.values())
def validator(path):
    name,sep,frag=path.partition('#')
    return V({'$ref':sch[name]['$id']+sep+frag},registry=reg)
observed=Counter()
def check(group,identifier,actual,expected):
    if actual!=expected:raise AssertionError((group,identifier,actual,expected))
    observed[group]+=1
def select(d,*names):return {k:d[k] for k in names}
consts=get('vectors/constraints-and-schemas.json')
for group in ['negative_chainview_schema_fixtures','negative_schema_fixtures','negative_semantic_fixtures']:
    for x in consts[group]:
        check(group+': schema verdict',x['id'],validator(x['schema']).is_valid(x['object']), group=='negative_semantic_fixtures')
def dec(a):
    return isinstance(a,str) and re.fullmatch(r'0|[1-9][0-9]*',a) is not None
def match(p,arg):
    op,pat=next(iter(p.items()))
    if type(arg) is int:
        if not 0<=arg<2**53:return False
        arg=str(arg)
        if not all(dec(x) for x in (pat if isinstance(pat,list) else [pat])):return False
    if op=='eq':return type(arg) is type(pat) and arg==pat
    if op=='in' or op=='not_in':return (arg in pat)==(op=='in')
    if op=='prefix':return isinstance(arg,str) and arg.startswith(pat)
    if op=='suffix':return isinstance(arg,str) and arg.endswith(pat)
    if op=='range':return dec(arg) and int(pat[0])<=int(arg)<=int(pat[1])
    if op=='hash_eq':return isinstance(arg,str) and sha(arg.encode()).hex()==pat
    raise ValueError(op)
def nar(parent,child):
    p,pv=next(iter(parent.items()));c,cv=next(iter(child.items()))
    if p=='range' and c=='eq' and type(cv) is not str:return False
    if p=='eq':return c=='eq' and type(pv) is type(cv) and pv==cv
    if c=='eq':return match(parent,cv)
    if c=='in':return all(match(parent,t) for t in cv)
    if p!=c:return False
    if p=='not_in':return set(pv)<=set(cv)
    if p=='range':return all(match(parent,t) for t in cv)
    if p=='hash_eq':return pv==cv
    return match(parent,cv)
for k in ('predicate_matches','predicate_narrowing'):
    for x in consts[k]:
        result=match(x['pred'],x['arg']) if k=='predicate_matches' else nar(x['parent'],x['child'])
        check(k,x['id'],result,x['expected'])
def primitive_wire(b):
    # SPEC-01 §7 steps 1-5. Replace only malformed numeric tokens OUTSIDE strings;
    # preserve duplicates and raw numbers to apply all-tree refusal precedence.
    if len(b)>4194304:return 'WIRE_SIZE',None
    try:s=b.decode()
    except UnicodeError:return 'WIRE_JSON',None
    if not s.startswith('{') or s[-1] in ' \t\r\n':return 'WIRE_JSON',None
    substr=re.compile(r'"(?:\\[\s\S]|[^"\\])*"')
    mask=substr.sub(lambda m:'_'*len(m[0]),s)
    depth=0
    for ch in mask:
        if ch in '[{':depth+=1
        if ch in ']}':depth-=1
        if depth<0:break
        if depth>16:return 'WIRE_SIZE',None
    numclass=r'[0-9eE+.-]+'
    grammar=r'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?'
    # Keep original string positions to avoid scanning quoted property/value text.
    bad=[]
    for m in re.finditer(r'(?<=[{\[,: \t\r\n])'+numclass+r'(?=[,}\] \t\r\n]|$)',mask):
        t=m[0]
        if re.search(r'[0-9]',t) and not re.fullmatch(grammar,t):bad.append(m.span())
    for i,j in reversed(bad):s=s[:i]+'0'+s[j:]
    numeric_bad=bool(bad); dup=False
    def pairs(items):
        nonlocal dup
        d=dict(items);dup|=len(d)!=len(items);return d
    def num(raw):
        nonlocal numeric_bad
        if not re.fullmatch(r'0|[1-9][0-9]{0,15}',raw) or int(raw)>=2**53:
            numeric_bad=True;return 0
        return int(raw)
    def const(_):raise ValueError()
    try:root=json.loads(s,object_pairs_hook=pairs,parse_int=num,parse_float=num,parse_constant=const)
    except ValueError:return 'WIRE_JSON',None
    if dup:return 'WIRE_DUPLICATE',None
    all_null=False;bad_string=False
    pay=root.get('payload',root)
    typ=pay.get('type') if isinstance(pay,dict) else None
    envelope='payload' in root
    allowed=None
    if typ in ('seallink-grant/1','seallink-termination/1'):
        allowed=(('payload',) if envelope else ())+({'seallink-grant/1':'terms_text','seallink-termination/1':'reason'}[typ],)
    elif not envelope and typ=='seallink-card/1':allowed=('role',)
    elif not envelope and not typ and set(root)<={'text','title','machine_terms'}:allowed=('text',)
    def walk(v,path=()):
        nonlocal all_null,bad_string
        if v is None:all_null=True
        elif isinstance(v,dict):
            for k,val in v.items():walk(k,('>>>key',));walk(val,path+(k,))
        elif isinstance(v,list):
            for i,val in enumerate(v):walk(val,path+(i,))
        elif isinstance(v,str):
            for ch in v:
                a=ord(ch)
                if (a<32 and not (ch=='\n' and path==allowed)) or 127<=a<=159 or 0xd800<=a<=0xdfff or 0xfdd0<=a<=0xfdef or a%65536 in (65534,65535):bad_string=True
    walk(root)
    if all_null:return 'WIRE_VALUE',None
    if numeric_bad:return 'WIRE_NUMBER',None
    if bad_string:return 'WIRE_STRING',None
    if jcs(root)!=b:return 'WIRE_NOT_CANONICAL',None
    return '',root
wire=get('vectors/wire-jcs-and-hashes.json')
for x in wire['jcs_positive']+wire['jcs_negative']:
    b=x['input_utf8'].encode() if 'input_utf8' in x else hx(x['input_hex'])
    check('JCS steps 1–5',x['id'],primitive_wire(b)[0],x.get('expected_refusal',''))
for x in wire['jcs_html_escaping_goldens']:
    b=jcs(x['object'])
    check('JCS HTML/hash',x['id'],(b.decode(),sha(b).hex(),sha(b).hex()),(x['canonical_jcs'],x['content_addr'],x['object_id']))
x=wire['claim_obj_golden']; b=jcs(x['claim_obj'])
check('claim golden','claim',(b.decode(),sha(b).hex()),(x['canonical_jcs'],x['object_id']))
x=wire['clause_commitment']; b=jcs(x['clause_obj'])
check('clause commitment','clause',(b.hex(),tag('seallink-clause/1',hx(x['salt_hex'])+b).hex()),(x['clause_jcs_hex'],x['commitment_hex']))
journal=wire['journal_commit_vectors']
state=tag('seallink-journal-init/1',jcs(select(journal,'journal_id','genesis','network')))
check('journal commitment','init',state.hex(),journal['c0'])
for step in journal['steps']:
    state=tag('seallink-journal-step/1',state+jcs(step['entry']))
    check('journal commitment',step['id'],state.hex(),step['c_after'])
def fsverity(data):
    def pages(s):return [sha(s[i:i+4096].ljust(4096,b'\0')) for i in range(0,len(s),4096)]
    leaves=pages(data)
    while len(leaves)>1:leaves=pages(b''.join(leaves))
    descriptor=struct.pack('<BBBBIQ',1,1,12,0,0,len(data))+(leaves[0] if leaves else bytes(32))+bytes(208)
    return sha(descriptor).hex()
ap=wire['artifact_and_log_primitives']
for x in ap['fsverity_sha256_linux']:
    if 'data_hex' in x:b=hx(x['data_hex'])
    else:b=b''.join(bytes([seg['byte']])*seg['length'] for seg in (x['data_segments'] if 'data_segments' in x else [x['data_pattern']]))
    check('fsverity',x['id'],(len(b),fsverity(b)),(x['data_len'],x['digest']))
for x in ap['artifact_target_ids']:check('artifact_target_id',x['id'],tag('seallink-artifact-id/1',jcs(select(x['artifact_identity'],'scheme','digest'))).hex(),x['target_id'])
for x in ap['auxpow_expected_index_goldens']:
    lcg=lambda n:(1103515245*n+12345)%2**32
    check('AuxPoW expected index',x['id'],lcg(lcg(x['nonce'])+x['chain_id'])%x['merkle_size'],x['expected_index'])
for k in ('log_id_golden','log_id_with_predecessor'):
    x=ap[k]
    check('log id',k,tag('seallink-log-id/1',jcs({a:b for a,b in x.items() if a!='log_id'})).hex(),x['log_id'])
x=ap['log_entry_digests']
for k in ('entry_0x01','entry_0x02','entry_0x03'):
    check('log entry digest',k,tag('seallink-log-entry/1',bytes([int(k[-2:],16)])+hx(x['input_content_addr'])).hex(),x[k])
def consistency(x):
    m=x['first'];n=x['second'];a=hx(x['first_root']);b=hx(x['second_root']);hashes=list(map(hx,x['hashes']))
    if not (0<m<=n) or len(hashes)>64:return False
    if m==n:return a==b and not hashes
    fn=m-1;sn=n-1
    while fn&1:fn>>=1;sn>>=1
    if fn and not hashes:return False
    fr=sr=(hashes.pop(0) if fn else a)
    H=lambda a,b:tag('seallink-log-ckpt-node/1',a+b)
    for h in hashes:
        if not sn:return False
        if fn&1 or fn==sn:
            fr=H(h,fr);sr=H(h,sr)
            while fn and not fn&1:fn>>=1;sn>>=1
        else:sr=H(sr,h)
        fn>>=1;sn>>=1
    return sn==0 and fr==a and sr==b
for x in wire['rfc9162_consistency_proofs']:check('RFC 9162 consistency',x['id'],consistency(x),x['expected_valid'])
led=get('vectors/ledger-scripts-and-opreturn.json')
for x in led['cast_to_bool_checks']:
    data=hx(x['item_hex']);truth=bool(data) and (any(data[:-1]) or data[-1] not in (0,128))
    check('script CastToBool',x['id'],truth,x['expected_bool'])
# Sharply scoped independently observed refusal codes. Never count passage through this
# prefix of the pipeline as ADMIT: later cryptographic and policy stages still apply.
types={a['type']:a for a in get('registry/object-types.json')['types']}
security=get('vectors/security-conformance.json')
runner=get('schemas/runner-contract.schema.json')['$defs']
for cname,runnername,missing,allowed in [('SecurityCase','commit_edge','raw_message_hex','raw_input_hex')]:
    arm=next(c['then']['properties']['inputs'] for c in runner[cname]['allOf'] if c['if']['properties']['runner']=={'const':runnername})
    probe=next(c['inputs'] for c in security['cases'] if c['runner']==runnername)
    rootid=sch['schemas/runner-contract.schema.json']['$id']
    v=validator('schemas/runner-contract.schema.json' + chr(35) + '/$defs/SecurityCase/allOf/7/then/properties/inputs')
    check('host-input closed witness',runnername,v.is_valid(dict(probe,**{allowed:'00'})),True)
    check('host-input closed witness',runnername,v.is_valid(dict(probe,**{missing:'00'})),False)
for case in security['cases']:
    if case['runner']!='raw_wire':continue
    x=case['inputs']
    if 'raw_bytes_hex' in x:b=hx(x['raw_bytes_hex'])
    elif 'raw_bytes_utf8' in x:b=x['raw_bytes_utf8'].encode()
    else:b=jcs(x['object'])
    code,root=primitive_wire(b)
    if not code:
        pay=root.get('payload',root)
        typ=pay.get('type') if isinstance(pay,dict) else None
        if 'max_wire_bytes' in x and len(b)>x['max_wire_bytes']:code='WIRE_SIZE'
        elif not isinstance(pay,dict):code='WIRE_MEMBER'
        elif typ not in types or typ!=x.get('expected_type',typ):code='WIRE_TYPE'
        elif len(b)>types[typ]['max_bytes']:code='WIRE_SIZE'
        elif types[typ]['module'] not in x.get('enabled_modules',['core',case['module']]):code='ACTION_UNSUPPORTED'
        elif not validator(types[typ]['schema']).is_valid(root):code='WIRE_MEMBER'
    if code:check('raw_wire independently established first refusal '+code,case['id'],code,case.get('expected_refusal'))
    else:observed['raw_wire NOT adjudicated beyond checked prefix']+=1
# Recompute the named schema boundaries against otherwise valid real corpus objects.
import copy
for path_,key,fields in [
    ('schemas/log.schema.json#/$defs/TrustedEpochAnchor','trusted_epoch_anchor',('checkpoints_root','log_root_height')),
    ('schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor','expected_cursor',('h_seg','last_tx_index')),
]:
    v=validator(path_)
    base=next(q['inputs'][key] for q in security['cases'] if isinstance(q['inputs'].get(key),dict) and v.is_valid(q['inputs'][key]))
    check('schema closure controls',key,v.is_valid(base),True)
    check('schema closure controls',key,v.is_valid(dict(base,unregistered_member=False)),False)
    for field in fields:
        check('schema closure controls',field,v.is_valid({a:b for a,b in base.items() if a!=field}),False)
for key,path_ in [('dest_accept_stmt',types['seallink-statement/1']['schema']),('release',types['seallink-release/1']['schema'])]:
    v=validator(path_)
    base=next(q['inputs'][key] for q in security['cases'] if isinstance(q['inputs'].get(key),dict) and v.is_valid(q['inputs'][key]))
    check('schema closure controls',key,v.is_valid(base),True)
    if key=='dest_accept_stmt':
        obj=copy.deepcopy(base);sub=obj['payload']['subject'];del sub['fencing_statement_id']
        check('schema closure controls',key,v.is_valid(obj),False)
        check('schema closure controls',key,v.is_valid({'payload':dict(base['payload'],subject=dict(base['payload']['subject'],unknown=True)),'signatures':base['signatures']}),False)
    else:
        for name,expected in [('org/out',True),('org/a.b',True),('org/...',True),('./x',False),('org/..',False),('org/./x',False)]:
            obj=copy.deepcopy(base);obj['payload']['product_id']=name
            check('schema closure controls',name,v.is_valid(obj),expected)
# BIP-340 verify-only arithmetic for the controlled x-only SignatureSet fixtures.
P=2**256-2**32-977
N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G=(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
   0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def pt_add(a,b):
    if a is None:return b
    if b is None:return a
    x,y=a;z,w=b
    if x==z and (y+w)%P==0:return None
    slope=((3*x*x)*pow(2*y,-1,P) if a==b else (w-y)*pow(z-x,-1,P))%P
    c=(slope**2-x-z)%P
    return c,(slope*(x-c)-y)%P
def mul(k,a):
    accum=None
    while k:
        if k&1:accum=pt_add(accum,a)
        a=pt_add(a,a);k>>=1
    return accum
def bip340(pk,sig,msg):
    x=int(pk,16);r=int(sig[:64],16);s=int(sig[64:],16)
    if x>=P or r>=P or s>=N or len(pk)!=64 or len(sig)!=128:return False
    t=(x**3+7)%P;y=pow(t,(P+1)//4,P)
    if y*y%P!=t:return False
    if y&1:y=P-y
    e=int.from_bytes(tag('BIP0340/challenge',hx(sig[:64]+pk)+msg),'big')%N
    point=pt_add(mul(s,G),mul((-e)%N,(x,y)))
    return point is not None and not (point[1]&1) and point[0]==r
def sigset(sigs,msg):
    p=sigs['policy'];pub=p['pks'];entries=sigs['sigs'];present=[s['pk'] for s in entries]
    return (1<=p['m']<=len(pub)<=32 and pub==sorted(set(pub)) and len(present)>=p['m']
        and set(present)<=set(pub) and present==sorted(set(present))
        and all(bip340(i['pk'],i['sig'],msg) for i in entries))
ss=wire['three_hashes_and_signatureset']
for key in ['envelope_2of3_subset_ab','envelope_2of3_subset_ac']:
    x=ss[key];o=x['object'];p=o['payload'];b=jcs(p);m=tag(p['type'],b)
    check('BIP340+3 hashes',key,(sigset(o['signatures'],m),sha(b).hex(),m.hex(),sha(jcs(o)).hex(),jcs(o).decode()),(True,x['object_id'],x['signing_digest'],x['content_addr'],x['canonical_jcs']))
for x in ss['negative_signaturesets']:
    o=x['object'];p=o['payload'];v=validator(types[p['type']]['schema'])
    if not v.is_valid(o):check('negative sigset evaluated',x['id'],'WIRE_MEMBER',x['expected_refusal']);continue
    if 'alg' not in o['signatures']['policy']:
        result=sigset(o['signatures'],tag(p['type'],jcs(p)))
        check('negative sigset evaluated',x['id'],'PASS' if result else 'WIRE_SIGNATURE',x['expected_refusal'])
# Recompute signed/unsigned content and metadata on all explicitly wrapped golden objects
# across the four traces, not a replay of their domain or journal postconditions.
def each(v):
    if isinstance(v,dict):
        yield v
        for child in v.values():yield from each(child)
    elif isinstance(v,list):
        for child in v:yield from each(child)
for f in sorted(Path('vectors').glob('trace*.json')):
    for node in each(get(f)):
        if not {'object','canonical_jcs','object_id','content_addr'}<=node.keys():continue
        o=node['object'];p=o.get('payload',o);buf=jcs(o)
        check('trace envelope hashes '+f.name[:8],node['object_id'],(buf.decode(),sha(jcs(p)).hex(),sha(buf).hex()),(node['canonical_jcs'],node['object_id'],node['content_addr']))
        if 'signing_digest' in node:check('trace typed signing digests',node['object_id'],tag(p['type'],jcs(p)).hex(),node['signing_digest'])
# Merkle membership / malformed proof, including odd-leaf unpaired carry and root binding.
mer=led['merkle_batch_0x02']
leaf=lambda d:tag('seallink-merkle-leaf/1',d)
combine=lambda l,r:tag('seallink-merkle-node/1',l+r)
sorted_leaves=sorted(set(mer['unsorted_input_digests']))
check('batch leaf sorting','order',sorted_leaves,mer['sorted_digests'])
level=[leaf(hx(x)) for x in sorted_leaves]
while len(level)>1:
    level=[combine(level[n],level[n+1]) if n+1<len(level) else level[n] for n in range(0,len(level),2)]
check('batch merkle','root',level[0].hex(),mer['merkle_root'])
for i,x in enumerate(mer['proofs']+[mer['negative_tampered_proof']]):
    cur=leaf(hx(x['leaf_digest']))
    for step in x['steps']:
        h=hx(step['hash']);cur=combine(h,cur) if step['side']=='L' else combine(cur,h)
    check('batch merkle',i,cur.hex()==x['root']==mer['merkle_root'],i<len(mer['proofs']))
# Decode precisely what §5.2 says. The five "critical_scope" strings differ
# from the tagged fixtures; store them as findings, not test successes.
actions={x['code']:x for x in get('registry/opreturn-actions.json')['actions']}
def frame(b):
    h=lambda t:f'0x{t:02x}'
    if b[2:6]==b'SLSC':return {}
    if b[:6]!=b'\x6a\x05SLNK' or not 9<=len(b)<=83 or not 1<=b[7]<=75 or b[7]!=len(b)-8:raise ValueError()
    n=b[6];body=b[8:];code=h(n)
    if 0x15<=n<=0x1f:return dict(action=code,critical_scope='critical_forward_only')
    if not (code in actions and actions[code].get('status')=='decided' or 0x20<=n<=0x2f):raise ValueError()
    if len(body)<34 or body[0]!=1:raise ValueError()
    d=dict(action=code,version=1,commitment=body[1:33].hex())
    if n in (11,12,19):
        if len(body)!={11:42,12:70,19:74}[n] or body[-1]!=0:raise ValueError()
        d['loc_type']='0x00'
        if n==11:d['h_c']=int.from_bytes(body[33:41],'little')
        if n in (12,19):
            pre='b2_' if n==19 else ''
            d[pre+'reg_txid']=body[33:65].hex();d[pre+'reg_vout']=int.from_bytes(body[65:69],'little')
            if n==19:d['delay_blocks']=int.from_bytes(body[69:73],'little')
    else:
        loc=body[33]
        if len(body)!=(34 if not loc else 66) or loc>5:raise ValueError()
        if 0x20<=n<=0x2f:d['advisory']=True
        elif h(loc) not in actions[code]['allowed_locators']:raise ValueError()
        d['loc_type']=h(loc)
        if loc:d['pointer']=body[34:].hex()
    return d
conflicts={}
for sec in ['opreturn_frames','opreturn_criticality','opreturn_ignored','opreturn_negative']:
    for x in led[sec]:
        try:actual=frame(hx(x['script_hex']))
        except ValueError:actual='CHAIN_FRAME_INVALID'
        expected=x.get('decoded',x.get('expected_refusal',{}))
        if sec=='opreturn_criticality' and isinstance(actual,dict) and actual.get('critical_scope')!=expected.get('critical_scope'):
            conflicts[x['id']]={'specified':actual,'fixture':expected}
        else:check('OP_RETURN '+sec,x['id'],actual,expected)
assert len(conflicts)==5
print(json.dumps({'jsonschema':version('jsonschema'),'counts':observed,'contract_conflicts':conflicts},indent=2))
