import json,re,collections
R='/home/agent/seallink-spec-d21-cold-66/'
md=open(R+'vectors/RUNNERS.md',encoding='utf-8').read().splitlines()
rows={}
for ln,line in enumerate(md,1):
    m=re.match(r'^\| `([a-z0-9_]+)` \| ([^|]+) \| ([^|]*) \| ([^|]*) \| (.*)\|$', line)
    if m and 170<ln<260:
        name=m.group(1)
        req=set(re.findall(r'`([a-z0-9_]+)`', m.group(3)))
        opt=set(re.findall(r'`([a-z0-9_]+)`', m.group(4)))
        rows[name]=(ln,req,opt)
s=json.load(open(R+'schemas/runner-contract.schema.json'))
sch={}
for a in s['$defs']['SecurityCase']['allOf']:
    r=a.get('if',{}).get('properties',{}).get('runner',{}).get('const')
    if r:
        inp=a['then']['properties']['inputs']
        sch[r]=(set(inp.get('properties',{}).keys()), set(inp.get('required',[])), inp.get('additionalProperties'))
# vector usage
use=collections.defaultdict(collections.Counter)
for line in open('/tmp/claude-1001/s/447856876254/scratchpad/e3/e3_cases.jsonl'):
    c=json.loads(line)
    for k in c['inputs']: use[c['runner']][k]+=1
E3=['statement','owner_command','auth_upgrade','auth_challenge','invocation','single_use_seal','bearer_session','session_lifecycle','migration','federation','assent','contract_assents','credential','journal_cas_fence','multi_step_journal','cert_entry_proof','set_entry','member_entry_proof']
for r in E3:
    if r not in rows or r not in sch: print('MISSING', r, r in rows, r in sch); continue
    ln,req,opt=rows[r]; props,sreq,ap=sch[r]
    doc=req|opt
    undocumented=sorted(k for k in props if k not in doc)
    used_undoc={k:use[r][k] for k in undocumented if use[r][k]}
    doc_not_in_schema=sorted(k for k in doc if k not in props)
    print(f"{r} (RUNNERS.md:{ln}) additionalProperties={ap}")
    if used_undoc: print('   schema-allowed & USED by vectors but not in RUNNERS:', used_undoc)
    if doc_not_in_schema: print('   in RUNNERS but rejected by closed schema:', doc_not_in_schema)
    if req!=sreq: print('   required differs: RUNNERS', sorted(req), 'schema', sorted(sreq))
