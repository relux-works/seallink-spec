"""Read-only fixture audit for 945e99c2; Python standard library only."""
import collections, json, pathlib, hashlib,copy
C=collections.Counter(); ByFile=collections.defaultdict(collections.Counter);examples=collections.defaultdict(list); defects=collections.Counter(); skipped=collections.Counter(); cverdict={}; not_obs=collections.defaultdict(dict)
def walk(a,p=(),skip=()):
 if isinstance(a,list):
  for i,v in enumerate(a):yield from walk(v,(*p,i),skip)
 if isinstance(a,dict):
  yield p,a
  for k,v in a.items():
   if k not in skip:yield from walk(v,(*p,k),skip)
def parse_name(h):
 try:
  s=bytes.fromhex(h);n={81:1,82:3,83:2}[s[0]];i=1
  for _ in range(n):
   op=s[i];i+=1
   if op<=75:ln=op
   else:
    w={76:1,77:2,78:4}[op];ln=int.from_bytes(s[i:i+w],'little');i+=w
   i+=ln
  if s[i] not in (0x75,0x6d,0x61):return None
  while i<len(s) and s[i] in (0x75,0x6d,0x61):i+=1
  return s[0],s[i:]
 except (IndexError,ValueError,TypeError,KeyError):return None
def merge(a,b):
 if not isinstance(b,dict):return copy.deepcopy(b)
 a=copy.deepcopy(a) if isinstance(a,dict) else {}
 for k,v in b.items():
  if v is None:a.pop(k,None)
  else:a[k]=merge(a.get(k),v)
 return a
def outputid(o):
 return hashlib.sha256(json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
def audit(f,ident,path,cv,ctx,scope):
 if not isinstance(cv,dict):return
 def count(prop,n=1):
  if prop in ('funding_tails_not_demonstrable','seal_mtp_unmaterialized','spender_unmaterialized','spender_claim','spender_inputs_compared'):
   k=f"{scope}:{prop}:{cverdict.get((f,ident),'trace/schema')}";skipped[k]+=n
   not_obs[k].setdefault('example',ident)
  C[scope+':'+prop]+=n;ByFile[f][scope+':'+prop]+=n
 def bug(k,*args):
  count('violation:'+k); g=scope+':'+k;defects[g]+=1
  if len(examples[g])<8:examples[g].append([f,ident,path,*args])
 count('snapshots')
 txs=cv.get('txs') or {};blocks=cv.get('blocks') or {};tip=cv.get('tip_height'); bh=cv.get('tip_hash'); br=cv.get('observation_bracket')
 if isinstance(br,dict):
  for side in ('start','end'):
   spec=br.get(side,{})
   count('bracket_endpoints')
   if (spec.get('hash'),spec.get('height'))!=(bh,tip):bug('bracket',side)
 for h in blocks.values():
  count('blocks')
  if tip is not None and h>tip:bug('block_above_tip',h,tip)
 heights=collections.defaultdict(set);confirmed_spends=collections.defaultdict(set); assertions={}; nameouts=collections.defaultdict(set); money={};oprs=collections.defaultdict(set);inputs={};firsts=[]; claims=[]
 for id,tx in txs.items():
  count('txs'); h=tx.get('confirmed_height')
  if h is not None:heights[id].add(h)
  ins=tx.get('inputs'); inputs[id]=set()
  if isinstance(ins,list):
   for j in ins:
    if not isinstance(j,dict):continue
    pt=(j.get('prev_txid'),j.get('prev_vout'))
    inputs[id].add(pt)
    if h is not None:confirmed_spends[pt].add(id)
  elif ins is not None:count('nonlist_inputs')
  for v,o in tx.get('outputs',{}).items():
   pt=(id,int(v)); money[pt]=o; count('outputs')
   if o.get('spent_by_txid'):claims.append((pt,o['spent_by_txid']))
   if o.get('script_pubkey_hex','').startswith('6a'):oprs[pt].add('indexed')
   if parse_name(o.get('script_pubkey_hex')):nameouts[pt].add(o.get('script_pubkey_hex'))
  def frame(tx,id):
   if 'opreturn_hex' in tx:
    count('opreturn_hex')
    if not any(o.get('script_pubkey_hex')==tx['opreturn_hex'] and o.get('value_sat')==0 for o in txs.get(id,{}).get('outputs',{}).values()):bug('bare_opreturn',id)
   for i,x in enumerate(tx.get('opreturns',[])):
    if 'vout' in x:oprs[id,x['vout']].add('list')
  frame(tx,id)
 # Include BOTH active names and all archived registration lineages, without assuming txs[] is complete.
 lins=list((cv.get('names') or {}).values())+[lin for rows in (cv.get('name_registrations') or {}).values() for lin in rows]
 for lin in lins:
  for u in lin['updates']:
   id=u['txid'];v=u['vout'];pt=(id,v);nameouts[pt].add(u['output_script_hex']);count('name_records')
   h=u.get('confirmed_height')
   if h is not None:heights[id].add(h)
   if 'prev_input' in u:
    pr=u['prev_input'];op=(pr['txid'],pr['vout']);count('history_prevouts')
    if h is not None:confirmed_spends[op].add(id)
    if id in txs and 'inputs'in txs[id] and op not in inputs[id]:bug('history_prev_vs_inputs',pt,op)
   if 'opreturn_hex' in u:
    count('history_opreturn')
    if not any(o.get('script_pubkey_hex')==u['opreturn_hex'] and o.get('value_sat')==0 for o in txs.get(id,{}).get('outputs',{}).values()):bug('unbacked_history_opreturn',id,u['vout'])
   for x in u.get('opreturns',[]):
    if 'vout' in x:oprs[id,x['vout']].add('history')
   if u.get('firstupdate_self_funded'):firsts.append(u)
 for pt,spenders in confirmed_spends.items():
  count('confirmed_spent_prevouts')
  if len(spenders)>1:bug('competing_spends',pt,sorted(spenders))
  for id in spenders:
   for hs in heights[id]:
    for hp in heights[pt[0]]:
     count('heights_compared')
     if hp>hs:bug('height_inversion',pt,id,hp,hs)
 for pt,id in claims:
  count('spender_claim')
  if id in txs and 'inputs' in txs[id]:
   count('spender_inputs_compared')
   if pt not in inputs[id]:bug('spender_inputs',pt,id)
  elif id not in txs:count('spender_unmaterialized')
  if confirmed_spends[pt]-{id}:bug('different_spender',pt,id,sorted(confirmed_spends[pt]))
 for pt in set(nameouts)&set(oprs):bug('vout_collision',pt)
 for u in firsts:
  id=u['txid'];q=parse_name(u['output_script_hex']); pp=set()
  for i in txs.get(id,{}).get('inputs',[]):
   if not isinstance(i,dict):continue
   op=(i.get('prev_txid'),i.get('prev_vout'))
   corr={i.get('prevout_script_pubkey_hex'),money.get(op,{}).get('script_pubkey_hex')}
   for s in corr:
    v=parse_name(s)
    if v and v[0]==81:pp.add(v[1])
  if pp and q:
   count('funding_tails_compared')
   if pp!={q[1]}:bug('funding_spk',id)
  else:count('funding_tails_not_demonstrable')
 # Match typed assent target_id to SHA256(JCS(contract)); include linked framework for a child contract.
 contracts={};assents=[]
 for _,a in walk(ctx,skip=('chain','chain_state','initial_chain_state','chain_patch')):
  if a.get('type')=='seallink-contract/1':contracts[outputid(a)]=a
  if a.get('type')=='seallink-assent/1' and a.get('target_type')=='seallink-contract/1':assents.append(a)
 for a in assents:
  tgt=a['target_id'];visited=set()
  while tgt in contracts and tgt not in visited:
   visited.add(tgt);o=contracts[tgt];seal=o.get('seal')
   if isinstance(seal,dict):
    tx=txs.get(seal.get('txid'),{}); h=tx.get('block_time',(cv.get('block_times') or {}).get(tx.get('block_hash')))
    if h is not None:
     count('seal_mtp_compared')
     if h>a['issued_at']:bug('seal_funded_after_assent',seal['txid'],h,a['issued_at'])
    else:count('seal_mtp_unmaterialized')
   tgt=o.get('framework_id')
def go():
 for fp in sorted(pathlib.Path('vectors').glob('*.json')):
  f=fp.name;ByFile[f];o=json.loads(fp.read_bytes())
  if 'cases' in o:
   for i,c in enumerate(o['cases']):
    ident=c.get('id',c.get('code')); inp=c['inputs']; exc=c.get('allow_malformed_chain') is True; verdict=c.get('expected_verdict','REFUSE'); scope='exempt' if exc else 'ordinary'
    cverdict[(f,ident)]=verdict;ByFile[f][scope+':cases:'+verdict]+=1
    if exc and verdict!='REFUSE':defects['positive_optout']+=1
    for p,d in walk(inp):
     if 'chain' in d:
      if d['chain'] is None:ByFile[f]['null_chain']+=1
      else:audit(f,ident,'.'.join(map(str,p+('chain',))),d['chain'],d,scope)
  elif f=='constraints-and-schemas.json':
   for c in o['negative_chainview_schema_fixtures']:audit(f,c['id'],'object',c['object'],{},'schema_fault')
  elif f.startswith('trace-'):
   cv=o.get('initial_chain_state',o.get('chain_state'));audit(f,'initial','chain',cv,o,'ordinary')
   if f.startswith('trace-02'):
    for k,c in o['name_recovery_positive_traces'].items():
     if isinstance(c,dict) and 'chain_state' in c:audit(f,k,'branch.chain_state',c['chain_state'],o,'ordinary')
   if f.startswith('trace-03'):
    for k,p in [('confirm_use_tx_patch',o['confirm_use_tx_patch']),('step_f_new_nonce_replay.chain_patch',o['child_1_trace']['step_f_new_nonce_replay']['chain_patch'])]:
     cv=merge(cv,p);audit(f,k,'merged',cv,o,'ordinary')
   else:
    for s in o.get('steps',[]):
     if 'chain_patch' in s:cv=merge(cv,s['chain_patch']);audit(f,s.get('name'),'merged',cv,o,'ordinary')
 return {'counts':dict(C),'per_file':dict(ByFile),'violations':dict(defects),'examples':dict(examples),'availability':dict(skipped),'availability_examples':dict(not_obs)}
if __name__=='__main__':print(json.dumps(go(),sort_keys=True,indent=2))
