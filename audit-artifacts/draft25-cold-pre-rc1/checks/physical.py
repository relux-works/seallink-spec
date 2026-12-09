"""Independent, read-only snapshot cross-check against the relationships in RUNNERS §2.3."""
from pathlib import Path
from collections import Counter, defaultdict
from copy import deepcopy
import json
def walk(x):
 if isinstance(x,dict):
  yield x
  for v in x.values():yield from walk(v)
 elif isinstance(x,list):
  for v in x:yield from walk(v)
def merge(a,b):
 if not isinstance(b,dict):return deepcopy(b)
 d=deepcopy(a) if isinstance(a,dict) else {}
 for k,v in b.items():
  if v is None:d.pop(k,None)
  else:d[k]=merge(d.get(k),v)
 return d
def trailing(s):
 # Parse pushed byte strings before consuming the name prefix's OP_DROP/OP_2DROP/OP_NOP.
 b=bytes.fromhex(s); i=1
 if not b or b[0] not in (0x51,0x52,0x53):return None
 argc={0x51:1,0x52:3,0x53:2}[b[0]]
 for _ in range(argc):
  n=b[i];i+=1
  if 0x4c<=n<=0x4e:
   size=1<<(n-0x4c);n=int.from_bytes(b[i:i+size],'little');i+=size
  elif n>75:return None
  i+=n
 while i<len(b) and b[i] in (0x6d,0x75,0x61):i+=1
 return b[i:].hex()
errors=defaultdict(list);count=Counter();suites={};logs=[];bare=[]; locations=Counter()
def snapshot(c,ctx,positive,inputs):
 t=c['txs']; blocks=c['blocks']; tip=c['tip_height']; spends=defaultdict(set); nameouts={}; times={}; loc={}
 def check(cond,key,more=''):
  count['tested:'+key]+=1
  if not cond: errors[key].append((ctx,str(more)[:160]))
 def time(h,v):
  if isinstance(h,int) and isinstance(v,int):
   check(times.setdefault(h,v)==v,'one_mtp_per_height',h)
 def record(txid,x):
  h=x.get('confirmed_height')
  if type(h)==int:
   check(h<=tip and blocks.get(x.get('block_hash'))==h,'confirmed_active',txid)
   check(loc.setdefault(txid,(h,x.get('block_hash')))==(h,x.get('block_hash')),'tx_lineage_height_hash',txid)
   time(h,x.get('block_time'))
 def input_(txid,x,pt,pv):
  if type(x.get('confirmed_height'))!=int:return
  spends[pt,pv].add(txid)
  if pt in t:
   h=t[pt].get('confirmed_height')
   check(isinstance(h,int) and h<=x['confirmed_height'],'confirmed_parent_order',pt)
 tipref={'height':tip,'hash':c['tip_hash']}
 check(len(set(blocks.values()))==len(blocks) and all(0<=h<=tip for h in blocks.values()),'unique_active_heights')
 check(blocks.get(c['tip_hash'])==tip,'active_tip')
 br=c.get('observation_bracket',{})
 if br:
  check(br.get('consistent') is not False and all(br[k]==tipref for k in ('start','end') if k in br),'observation_bracket')
 if c.get('rebracket_tip'):check(all(c['rebracket_tip'].get(k)==v for k,v in tipref.items()),'rebracket_tip')
 if type(c.get('best_header_height'))==int:check(c['best_header_height']>=tip,'header_tip')
 time(tip,c.get('tip_median_time_past'))
 for h,bt in c.get('block_times',{}).items():time(int(h),bt)
 for txid,x in t.items():
  count['tx_observations']+=1;record(txid,x);outs=x.get('outputs',{})
  if positive and x.get('opreturn_hex'):check(bool(outs),'legacy_only_opreturn',txid)
  for idx,op in enumerate(x.get('opreturns',[])):
   if isinstance(op,dict) and 'vout' in op and (positive or str(op['vout']) in outs):
    o=outs.get(str(op['vout']),{})
    check(o.get('script_pubkey_hex')==op.get('script_pubkey_hex') and o.get('value_sat')==op.get('value_sat'),'indexed_opreturn',txid)
  for v,o in outs.items():
   sp=o.get('spent_by_txid'); script=o.get('script_pubkey_hex','')
   if script.startswith('6a05534c4e4b'):check(o.get('value_sat')==0,'zero_slnk_value',txid)
   if sp in t:
    ins=t[sp].get('inputs',[])
    if ins or positive:check(any((i.get('prev_txid'),i.get('prev_vout'))==(txid,int(v)) for i in ins),'spender_reverse',sp)
   if sp and sp not in t:count['spent_by_without_tx_body']+=1
  for i in x.get('inputs',[]):
   parent=i.get('prev_txid');v=i.get('prev_vout');input_(txid,x,parent,v)
   o=t.get(parent,{}).get('outputs',{}).get(str(v))
   if o:
    if 'script_pubkey_hex' in o and 'prevout_script_pubkey_hex' in i:check(o['script_pubkey_hex']==i['prevout_script_pubkey_hex'],'prevout_script',txid)
    if type(x.get('confirmed_height'))==int and (positive or 'spent_by_txid' in o):check(o.get('spent_by_txid')==txid,'spender_forward',txid)
 for name,l in list(c.get('names',{}).items())+[(n,l) for n,ls in c.get('name_registrations',{}).items() for l in ls]:
  prev=-1
  for u in l.get('updates',[]):
   key=(u.get('txid'),u.get('vout')); txid,v=key; x=t.get(txid);record(txid,u)
   check(nameouts.setdefault(key,name)==name,'unique_name_outpoint',key)
   h=u.get('confirmed_height')
   if type(h)==int:check(h>=prev,'lineage_order',txid);prev=h
   pi=u.get('prev_input',{})
   if pi:input_(txid,u,pi.get('txid'),pi.get('vout'))
   if x:
    o=x.get('outputs',{}).get(str(v),{})
    if o:
     s=o.get('script_pubkey_hex')
     check(not (s or '').startswith('6a'),'name_opreturn_collision',key)
     if s and u.get('output_script_hex'):check(s==u['output_script_hex'],'name_script',key)
    if u.get('firstupdate_self_funded') is True:
     fu=u['output_script_hex']; cps=[i.get('prevout_script_pubkey_hex') or t.get(i.get('prev_txid'),{}).get('outputs',{}).get(str(i.get('prev_vout')),{}).get('script_pubkey_hex','') for i in x.get('inputs',[])]
     try:match=any(s.startswith('51') and trailing(s)==trailing(fu) for s in cps)
     except (ValueError,IndexError):match=False
     check(match,'self_funded_script',txid)
    if pi and pi.get('sighash_bytes') and x.get('inputs'):
     for i in x['inputs']:
      if (i.get('prev_txid'),i.get('prev_vout'))!=(pi.get('txid'),pi.get('vout')):continue
      # Fixture DER signatures: sequence length includes all but the prefix and final sighash byte.
      witness=[bytes.fromhex(w) for w in i.get('witness',[])]
      tags=[w[-1] for w in witness if len(w)>=9 and w[0]==0x30 and w[1]+3==len(w) and w[2]==2]
      if tags:check(set(tags)==set(pi['sighash_bytes']),'sighash_metadata',key)
 for op,who in spends.items():check(len(who)==1,'unique_confirmed_spender',op)
 for a in sorted(times):
  for b in sorted(times):
   if b>a:check(times[b]-times[a]>=(b-a)//6,'mtp_chronology',(a,b))
 # Explicit contract / framework links in individual bundle dictionaries.
 for d in inputs:
  for ck,ak in [('contract','assent'),('contract','contract_assents'),('framework_contract','framework_assents')]:
   co=d.get(ck);aa=d.get(ak)
   if not isinstance(co,dict) or not aa:continue
   seal=(co.get('payload',co)).get('seal',{})
   if not isinstance(seal,dict):continue
   seal=t.get(seal.get('txid'),{}).get('block_time')
   for ass in aa if isinstance(aa,list) else [aa]:
    if not isinstance(ass,dict):continue
    stamp=ass.get('payload',ass).get('issued_at')
    if type(seal)==int and type(stamp)==int:check(seal<=stamp,'seal_before_assent',(seal,stamp))
def scan(d,ctx,kind):
 n=0
 def visit(x,path):
  nonlocal n
  if isinstance(x,dict):
   if {'txs','tip_height','tip_hash','blocks'}.issubset(x):
    snapshot(x,ctx+' '+path,kind!='REFUSE',contexts);n+=1
    return
   for k,v in x.items():
    if 'patch' in k:continue
    visit(v,path+'/'+k)
  elif isinstance(x,list):
   for j,v in enumerate(x):visit(v,path+'/'+str(j))
 contexts=[v for v in walk(d) if ('contract' in v or 'framework_contract' in v)]
 visit(d,'')
 return n
def log_heights(case):
 # Direct seq-1 transaction, self-pointing anchor and/or persisted records for same root.
 i=case['inputs']; txs=(i.get('chain') or {}).get('txs',{});roots=defaultdict(list)
 predecessors={d['log_id']:d['predecessor_log_id'] for d in walk(i) if isinstance(d.get('log_id'),str) and isinstance(d.get('predecessor_log_id'),str)}
 for d in walk(i):
  # A seq-1 in a successor epoch is not root L0's seq-1. Follow available
  # predecessor links when older journal records omit root_log_id.
  lid=d.get('root_log_id') or d.get('log_id')
  seen=set()
  while lid in predecessors and lid not in seen:
   seen.add(lid);lid=predecessors[lid]
  if isinstance(lid,str) and type(d.get('log_root_height'))==int:
   roots[lid].append(('declared',d['log_root_height']))
   gen=d.get('genesis_seal_outpoint')
   if d.get('log_id')==lid and isinstance(gen,dict):
    who=txs.get(gen.get('txid'),{}).get('outputs',{}).get(str(gen.get('vout')),{}).get('spent_by_txid')
    h=txs.get(who,{}).get('confirmed_height')
    if type(h)==int:roots[lid].append(('root_spend',h))
   if d.get('log_id')==lid and (d.get('seq')==1 or d.get('max_seq')==1):
    h=txs.get(d.get('checkpoint_txid'),{}).get('confirmed_height')
    if type(h)==int:roots[lid].append(('root_checkpoint',h))
  for k,o in d.items():
   if not isinstance(o,dict):continue
   p=o.get('payload')
   if isinstance(p,dict) and p.get('seq')==1 and p.get('log_id') and not p.get('predecessor_log_id'):
    h=txs.get(d.get(k+'_txid'),{}).get('confirmed_height')
    if type(h)==int:roots[p['log_id']].append(('root_checkpoint',h))
 for lid,vs in roots.items():
  if not any(k=='declared' for k,h in vs):continue
  bad=len(set(h for k,h in vs))>1
  group='independently_bound' if any(k!='declared' for k,h in vs) else 'declarations_only'
  count['log_root_'+group]+=1
  if bad:logs.append((case.get('id',case.get('code')),case.get('expected_verdict','REFUSE'),case.get('expected_refusal'),vs))
for p in sorted(Path('vectors').glob('*.json')):
 d=json.loads(p.read_bytes()); n=0; ex=0; ab=0
 for c in d.get('cases',[]):
  neg=c.get('expected_verdict','REFUSE')
  log_heights(c)
  if c.get('allow_malformed_chain') is True:
   ex+=1
   if neg!='REFUSE':bare.append((p.name,c.get('id',c.get('code')),neg))
   continue
  n+=scan(c['inputs'],p.name+':'+c.get('id',c.get('code','')),neg)
 if 'cases' not in d:
  if p.name.startswith('trace-'):
   n+=scan(d,p.name,'TRACE')
   state=d.get('initial_chain_state',{})
   for idx,step in enumerate(d.get('steps',[]),1):
    if 'chain_patch' in step:
     state=merge(state,step['chain_patch']); snapshot(state,f'{p.name} step {idx}',True,[]);ab+=1
   if 'confirm_use_tx_patch' in d:
    state=merge(state,d['confirm_use_tx_patch']); snapshot(state,p.name+' confirm',True,[]);ab+=1
    for v in walk(d['child_1_trace']):
     if 'chain_patch' in v:
      state=merge(state,v['chain_patch']);snapshot(state,p.name+' child_1',True,[]);ab+=1
  # The explicitly schema-invalid objects exercise validation, not observations; inventory.
 suites[p.name]={'bytes':p.stat().st_size,'base_snapshots':n,'materialized_patches':ab,'exempt_cases':ex,'schema_invalid_chain_documents':len(d.get('negative_chainview_schema_fixtures',[]))}
result={'suites':suites,'counts':count,'invalid_exemptions':bare,'log_disagreements':logs,'errors':{k:{'count':len(v),'observations':v} for k,v in errors.items()}}
print(json.dumps(result,indent=2))
