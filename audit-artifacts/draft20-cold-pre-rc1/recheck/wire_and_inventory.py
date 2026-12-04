"""Offline standards audit of the pinned tree. Imports no SealLink code."""
import json,re,sys
from pathlib import Path
from urllib.parse import urljoin,urldefrag
from jsonschema import Draft202012Validator
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

def jcs(x): # fixture keys are ASCII; integer-only
    return json.dumps(x,ensure_ascii=False,separators=(',',':'),sort_keys=True).encode()
def walk(n):
    yield n
    if isinstance(n,dict):
        for x in n.values():yield from walk(x)
    if isinstance(n,list):
        for x in n:yield from walk(x)
files=sorted([*Path('schemas').glob('*.schema.json'),*Path('conformance/schemas').glob('*.schema.json')])
docs={p:json.loads(p.read_bytes()) for p in files}
byid={s['$id']:s for s in docs.values()}
refs=0
def resolve(doc,ref):
    url,fragment=urldefrag(urljoin(doc['$id'],ref))
    obj=byid[url]
    if fragment:
        for i in fragment[1:].split('/'):obj=obj[i.replace('~1','/').replace('~0','~')]
    return obj
for schema in docs.values():
    assert schema['$schema']=='https://json-schema.org/draft/2020-12/schema'
    Draft202012Validator.check_schema(schema)
    for n in walk(schema):
        if isinstance(n,dict) and '$ref' in n:
            refs+=1;resolve(schema,n['$ref'])
reg={x['type']:x for x in json.load(open('registry/object-types.json'))['types']}
for typ,entry in reg.items():
    path,fragment=urldefrag(entry['schema'])
    shape=resolve(docs[Path(path)],'#'+fragment)
    assert shape.get('additionalProperties') is False or shape.get('unevaluatedProperties') is False or 'oneOf' in shape or 'allOf' in shape,typ
print(f'{len(docs)} schemas, {refs} $refs resolved offline; {len(list(Path("registry").glob("*.json")))} registry files; {len(reg)} type targets resolved')
pks=sorted(f'{ec.derive_private_key(i,ec.SECP256K1()).public_key().public_numbers().x:064x}' for i in range(1,33))
ownerkeys=sorted(ec.derive_private_key(i,ec.SECP256K1()).public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.CompressedPoint).hex() for i in range(33,48))
policy=dict(m=32,pks=pks)
sigs=dict(policy=policy,sigs=[dict(pk=k,sig='11'*64) for k in pks])
print('BIP340 SignatureSet.bytes',len(jcs(sigs)),'policy.bytes',len(jcs(policy)))
def validate(t,env):
    # All schema retrieval is from the in-memory pinned store.
    import jsonschema
    from jsonschema import RefResolver
    path,frag=urldefrag(reg[t]['schema']); parent=docs[Path(path)]
    validator=Draft202012Validator(resolve(parent,'#'+frag),resolver=RefResolver.from_schema(parent,store=byid))
    validator.validate(env)

# Compute actual wire length from public vector payloads; replace ALL role keys,
# include copies of the policy in payload; this test does not verify signatures.
S={f'seallink-{k}/1' for k in ('end','log-revocation','log-reinstatement')}
W={f'seallink-{k}/1' for k in ('assent','termination','statement','grant')}
for p in sorted(Path('vectors').glob('*.json')):
    for e in walk(json.loads(p.read_bytes())):
        if not (isinstance(e,dict) and isinstance(e.get('payload'),dict)):continue
        pl=e['payload'];t=pl.get('type')
        if t in S and 'signatures' in e:
            pl['issuer']['role_policy']=policy
            pl['issuer']['owner_policy']=dict(kind='multisig',m=15,pks=ownerkeys)
            pl['issuer']['name']='id/'+'g'*252
            env=dict(payload=pl,signatures=sigs)
            validate(t,env)
            print(t,len(jcs(env)), reg[t]['max_bytes'],'schema ok, 15-key owner; 32-key role & sigs')
            S.remove(t)
        if t in W and 'guardian_approvals' in e and 'guardian_context' in pl:
            approvals=[dict(slot=i,revision=2**53-1,guardian_name='id/'+str(i)+'g'*251,signatures=sigs) for i in range(1,9)]
            pl['guardian_context']['revision']=2**53-1
            env=dict(payload=pl,guardian_approvals=approvals)
            try:validate(t,env)
            except Exception:continue
            print(t,len(jcs(env)),reg[t]['max_bytes'],'schema ok, 8x32, max-length names and revisions')
            W.remove(t)
print('missing size witnesses',sorted(S|W))
print('8x32 approval overhead excluding payload bytes',len(jcs(dict(guardian_approvals=approvals,payload={}))) - 2)
for item in json.load(open('vectors/ledger-scripts-and-opreturn.json'))['opreturn_frames']:
    if item.get('action') in ('0x0c','0x13'):
        print('OP_RETURN',item.get('action'),{k:len(bytes.fromhex(v)) for k,v in item.items() if isinstance(v,str) and v.startswith('6a')})
print('single SPV field maxima together',2000000+3*800000,'page',4194304,'excess before overhead',2000000+3*800000-4194304)
adrs=sorted(Path('decisions').glob('ADR-*.md'));idx=Path('decisions/README.md').read_text();missing=[]
for f in [*adrs,Path('decisions/README.md')]:
    source=f.read_text()
    if f in adrs:assert f.name in idx
    for target in re.findall(r'\[[^]]+\]\(([^)#]+?)(?:#[^)]*)?\)',source):
        if '://' not in target and not (f.parent/target).exists():missing.append((f.name,target))
print('ADR inventory',len(adrs),'relative links missing',missing)
norm='\n'.join(p.read_text() for p in [*Path('spec').glob('*.md'),*Path('profiles').glob('PROFILE*.md')])
rule_re=r'\bSL-[A-Z]{4}-\d{3}\b';rules=set(re.findall(rule_re,norm));anchor_count=0;distinct=set()
for a in adrs:
    source=a.read_text();line=next((x for x in source.splitlines() if 'Normative Anchor' in x),'')
    ids=set(re.findall(rule_re,line));anchor_count+=len(ids);distinct.update(ids)
    assert not set(re.findall(rule_re,source))-rules
print('ADR header full rule IDs:',anchor_count,'references;',len(distinct),'distinct; all explicit full rule IDs in ADR text found in spec/profile corpus')
