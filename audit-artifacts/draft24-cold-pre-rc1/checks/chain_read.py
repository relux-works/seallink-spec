"""Read-only, stdlib-only audit of draft.24 serialized ChainViews. Run in tag root."""
from collections import Counter, defaultdict
from copy import deepcopy
from pathlib import Path
import argparse
import json

coverage=Counter()
observations=Counter()
violations=defaultdict(list)
examples=defaultdict(set)
badcases=defaultdict(set)
case_counts=Counter()

def merge(obj,patch):
    if not isinstance(patch,dict): return deepcopy(patch)
    merged=deepcopy(obj) if isinstance(obj,dict) else {}
    for k,v in patch.items():
        if v is None: merged.pop(k,None)
        else: merged[k]=merge(merged.get(k),v)
    return merged

def pushes(script,p):
    op=script[p];p+=1
    if op<=75: n=op
    elif op in (76,77,78):
        b=1<<(op-76);n=int.from_bytes(script[p:p+b],'little');p+=b
    else: raise ValueError('not push')
    if n+p>len(script): raise ValueError('truncated')
    return p+n

def trailing(hx,op):
    raw=bytes.fromhex(hx)
    if not raw or raw[0]!=op:return None
    p=1
    for _ in range({81:1,82:3,83:2}[op]):p=pushes(raw,p)
    if p==len(raw) or raw[p] not in (0x6d,0x75,0x61):return None
    while p<len(raw) and raw[p] in (0x6d,0x75,0x61):p+=1
    return raw[p:].hex()

def view(chain,key,kind,path):
    source,caseid=key
    coverage[(source,kind)]+=1
    if kind=='explicit-malformed':return
    def alert(test,*evidence):
        category=(kind if kind=='schema-invalid' else 'ordinary', test)
        badcases[category].add((source,caseid)); examples[category].add((source,caseid,path))
        if len(violations[category])<12: violations[category].append([source,caseid,kind,path,*evidence])
    def tick(test,n=1):
        observations[(kind,test)]+=n
    tip=chain['tip_height']; txs=chain.get('txs',{}); blocks=chain.get('blocks',{})
    per_height=defaultdict(list)
    for bh,h in blocks.items():
        tick('block');per_height[h].append(bh)
        if h>tip:alert('block-above-tip',bh,h,tip)
    for h,hs in per_height.items():
        if len(hs)>1:alert('multiple-active-hashes-at-height',h,hs[:4])
    b=chain.get('observation_bracket',{})
    t={'height':tip,'hash':chain.get('tip_hash')}
    if isinstance(b,dict) and any(b.get(k)!=t for k in ('start','end')):alert('bracket',b,t)
    if chain.get('tip_hash') in blocks and blocks[chain['tip_hash']]!=tip:alert('tip-disagrees-with-blocks')
    spends=defaultdict(list); block_mtps=defaultdict(set); names=defaultdict(set)
    def confirm(rec,label):
        h=rec.get('confirmed_height')
        if h is None:return
        bh=rec.get('block_hash')
        if bh is None or blocks.get(bh)!=h or h>tip:alert('confirmation-not-active',label,h,bh,blocks.get(bh),tip)
        if bh and 'block_time' in rec:block_mtps[bh].add(rec['block_time'])
    casedoc=contexts.get(key,{})
    def chronology(obj):
        if not isinstance(obj,dict):return
        for ck,ak in [('contract','assent'),('contract','assents'),('contract','contract_assents'),('framework_contract','framework_assents')]:
            contract=obj.get(ck); assents=obj.get(ak)
            if not isinstance(contract,dict) or not assents:continue
            seal=contract.get('seal',{}).get('txid'); st=txs.get(seal,{}).get('block_time')
            if not isinstance(st,int):continue
            for assent in assents if isinstance(assents,list) else [assents]:
                if isinstance(assent,dict):
                    issued=assent.get('payload',{}).get('issued_at')
                    if isinstance(issued,int):
                        tick('paired-assent-mtp')
                        if st>issued:alert('seal-confirmation-after-assent',seal,st,issued)
    chronology(casedoc);chronology(casedoc.get('bundle',{}))
    for tid,tx in txs.items():
        tick('tx');confirm(tx,tid)
        outputs=tx.get('outputs',{}); h=tx.get('confirmed_height')
        ins=tx.get('inputs',[])
        if isinstance(ins,list):
            if h is not None and ins:
                values=[txs.get(i.get('prev_txid'),{}).get('outputs',{}).get(str(i.get('prev_vout')),{}).get('value_sat') for i in ins]
                explicit_outputs=[o.get('value_sat') for o in outputs.values() if 'value_sat' in o]
                if all(isinstance(v,int) for v in values) and sum(values)<sum(explicit_outputs):
                    alert('listed-outputs-exceed-listed-inputs',tid,sum(values),sum(explicit_outputs))
            for i in ins:
                prev=(i.get('prev_txid'),str(i.get('prev_vout')))
                parent=txs.get(prev[0],{})
                o=parent.get('outputs',{}).get(prev[1],{})
                ph=parent.get('confirmed_height')
                if h is not None:
                    if parent.get('in_mempool') is True:alert('confirmed-spends-mempool-parent',tid,prev)
                    if o.get('script_pubkey_hex','').startswith('6a'):alert('confirmed-spends-opreturn',tid,prev)
                    tick('confirmed-input');spends[prev].append(tid)
                    if ph is not None and ph>h:alert('parent-above-spender',tid,prev,h,ph)
                    if o and (o.get('spent_by_txid') is not None or kind in ('positive','trace','uncertain')) and o.get('spent_by_txid')!=tid:alert('spend-index-different-spender',prev,tid,o.get('spent_by_txid'))
                if 'script_pubkey_hex' in o and 'prevout_script_pubkey_hex' in i and o['script_pubkey_hex']!=i['prevout_script_pubkey_hex']:
                    alert('input-prevout-script-mismatch',tid,prev,o['script_pubkey_hex'][:96],i['prevout_script_pubkey_hex'][:96])
        for pos,o in outputs.items():
            dest=o.get('spent_by_txid')
            if dest is not None:
                tick('spent-by');stx=txs.get(dest,{})
                if isinstance(stx.get('inputs'),list) and not any(i.get('prev_txid')==tid and str(i.get('prev_vout'))==pos for i in stx['inputs']):
                    alert('spend-index-no-matching-input',tid,pos,dest)
                if dest not in txs:tick('spent-by-unmaterialized')
            if o.get('script_pubkey_hex','').startswith('6a05534c4e4b') and o.get('value_sat')!=0:alert('slnk-nonzero-or-unknown-value',tid,pos,o.get('value_sat'))
        if tx.get('opreturn_hex') and not any(o.get('script_pubkey_hex')==tx['opreturn_hex'] for o in outputs.values()):alert('bare-opreturn',tid,tx['opreturn_hex'][:80])
        for o in tx.get('opreturns',[]):
            idx=outputs.get(str(o['vout']),{})
            if (idx.get('script_pubkey_hex'),idx.get('value_sat'))!=(o['script_pubkey_hex'],o['value_sat']):alert('opreturns-index-disagree',tid,o['vout'])
    for prev,ids in spends.items():
        if len(set(ids))>1:alert('competing-confirmed-spends',prev,ids)
        if len(set(ids))<len(ids):alert('duplicate-input-in-tx',prev,ids)
    lineage_spends=defaultdict(set)
    for name,l in ([(n,l) for n,l in chain.get('names',{}).items()]+[(n,l) for n,ls in chain.get('name_registrations',{}).items() for l in ls]):
        prior_h=None
        for u in l.get('updates',[]):
            tick('lineage-update')
            tid=u.get('txid'); pos=str(u.get('vout')); tx=txs.get(tid,{}); idx=tx.get('outputs',{}).get(pos,{})
            names[(tid,pos)].add(name)
            confirm(u,tid)
            uh=u.get('confirmed_height')
            if isinstance(uh,int):
                if prior_h is not None and uh<prior_h:alert('lineage-update-height-inversion',name,tid,prior_h,uh)
                prior_h=uh
                pi=u.get('prev_input',{})
                if 'txid' in pi and 'vout' in pi:
                    ref=(pi['txid'],str(pi['vout']))
                    lineage_spends[ref].add(tid)
                    ph=txs.get(pi['txid'],{}).get('confirmed_height')
                    if isinstance(ph,int) and ph>uh:alert('lineage-parent-above-update',name,tid,ph,uh)
            if tx:
                if any(tx.get(k)!=u.get(k) for k in ('confirmed_height','block_hash')):alert('lineage-tx-height-hash-disagree',tid)
                if idx.get('script_pubkey_hex','').startswith('6a') or any(str(o['vout'])==pos for o in tx.get('opreturns',[])):alert('name-opreturn-index-collision',tid,pos)
                prev=u.get('prev_input',{}); txins=tx.get('inputs')
                if prev.get('txid') and isinstance(txins,list) and not any(i.get('prev_txid')==prev['txid'] and i.get('prev_vout')==prev.get('vout') for i in txins):
                    alert('lineage-prev-input-differs-from-tx',tid,prev['txid'],prev.get('vout'))
                if 'script_pubkey_hex' in idx and 'output_script_hex' in u and idx['script_pubkey_hex']!=u['output_script_hex']:
                    alert('name-index-script-mismatch',tid,pos,idx['script_pubkey_hex'][:90],u['output_script_hex'][:90])
            if u.get('op')=='NAME_FIRSTUPDATE' and u.get('firstupdate_self_funded') is True:
                tick('self-funded')
                ins=tx.get('inputs')
                if not isinstance(ins,list) or not ins:tick('self-funded-without-materialized-input');continue
                try: dest=trailing(u.get('output_script_hex',''),82)
                except (ValueError,IndexError):dest=None
                newtails=[]
                for i in ins:
                    p=txs.get(i.get('prev_txid'),{}).get('outputs',{}).get(str(i.get('prev_vout')),{})
                    src=p.get('script_pubkey_hex') or i.get('prevout_script_pubkey_hex') or ''
                    if src.startswith('51'):
                        try:newtails.append(trailing(src,81))
                        except (ValueError,IndexError):newtails.append(None)
                if newtails and (not dest or dest not in newtails):alert('self-funded-mismatch',tid,newtails,dest)
                if not newtails:tick('self-funded-without-name-new-script')
    for prev,ids in lineage_spends.items():
        if len(set(spends.get(prev,[]))|ids)>1:alert('lineage-competing-spend',prev,sorted(set(spends.get(prev,[]))|ids))
    for prev,ls in names.items():
        if len(ls)>1:alert('distinct-names-on-one-output',prev,sorted(ls))
    for bh,ts in block_mtps.items():
        if len(ts)>1:alert('multiple-mtp-for-one-block',bh,sorted(ts)[:6])
    if set(chain.get('absent_txids',[]))&set(txs):alert('known-and-absent-tx')
    declared_times=chain.get('block_times',{})
    known={h: set(block_mtps[hs[0]]) for h,hs in per_height.items() if block_mtps.get(hs[0])}
    if 'tip_median_time_past' in chain:known.setdefault(tip,set()).add(chain['tip_median_time_past'])
    for h,t0 in declared_times.items():known.setdefault(int(h),set()).add(t0)
    pts=sorted(known)
    for h1,h2 in zip(pts,pts[1:]):
        if max(known[h1])>min(known[h2]):alert('mtp-height-inversion',h1,sorted(known[h1]),h2,sorted(known[h2]))
    if len(known.get(tip,[]))>1:alert('conflicting-tip-mtp',tip,sorted(known[tip]))
    for bh,ts in block_mtps.items():
        expected=declared_times.get(str(blocks.get(bh)))
        if expected is not None and any(t!=expected for t in ts): alert('mtp-differs-from-block-times',bh,sorted(ts),expected)

def walk(node,p,key,kind):
    if isinstance(node,dict):
        if 'tip_height' in node and any(k in node for k in ['blocks','txs','names']):
            view(node,key,kind,p);return
        for k,v in node.items():
            if k.endswith('patch'):continue
            walk(v,p+'/'+k,key,kind)
    elif isinstance(node,list):
        for i,v in enumerate(node):walk(v,p+'/'+str(i),key,kind)

contexts={}

def instrument_control():
    """Only in-memory synthetic data: check detection and the nearby coherent counterpart."""
    key=('control','control')
    base={'tip_height':3,'tip_hash':'B','observation_bracket':{'start':{'height':3,'hash':'B'},'end':{'height':3,'hash':'B'}},'blocks':{'A':1,'B':3},
        'txs':{'p':{'confirmed_height':1,'block_hash':'A','outputs':{'0':{'script_pubkey_hex':'51','value_sat':5,'spent_by_txid':'s'}}},
        's':{'confirmed_height':3,'block_hash':'B','inputs':[{'prev_txid':'p','prev_vout':0}], 'outputs':{'0':{'script_pubkey_hex':'51','value_sat':4}}}},'names':{}}
    def check(c):
        violations.clear();examples.clear();badcases.clear()
        view(c,key,'positive','control')
        return {k[1] for k in violations}
    assert not check(base)
    funding=deepcopy(base);funding['txs']['s']['outputs']['0']['value_sat']=6
    assert check(funding)=={'listed-outputs-exceed-listed-inputs'}
    competing=deepcopy(base);competing['txs']['s2']=deepcopy(competing['txs']['s'])
    assert check(competing)=={'competing-confirmed-spends','spend-index-different-spender'}
    frame=deepcopy(base);o=frame['txs']['s']['outputs']['0']
    o.update(script_pubkey_hex='6a05534c4e4b142201'+'00'*33,value_sat=0)
    assert not check(frame)
    del o['value_sat']
    assert check(frame)=={'slnk-nonzero-or-unknown-value'}
    print('Instrument controls: coherent transaction passes; output deficit, competing spend and missing SLNK amount each produce their named diagnosis.')

def scan(output):
    global contexts
    for f in sorted(Path('vectors').glob('*.json')):
        x=json.loads(f.read_bytes());short=f.name
        if 'cases' in x:
            for c in x['cases']:
                v=c.get('expected_verdict','REFUSE'); flag=c.get('allow_malformed_chain',False)
                kind='explicit-malformed' if flag else 'negative' if v=='REFUSE' else 'uncertain' if v=='UNCERTAIN' else 'positive'
                if flag and v!='REFUSE':raise ValueError((short,c.get('id'),v))
                contexts={(short,c.get('id',c.get('code'))):c['inputs']}
                case_counts[(short,kind)]+=1;walk(c['inputs'],'inputs',(short,c.get('id',c.get('code'))),kind)
        elif 'negative_chainview_schema_fixtures' in x:
            for c in x['negative_chainview_schema_fixtures']:walk(c['object'],'object',(short,c['id']),'schema-invalid')
        else:
            walk(x,'',(short,'base'),'trace')
            if 'initial_chain_state' in x:
                state=x['initial_chain_state']
                if 'confirm_use_tx_patch' in x:
                    state=merge(state,x['confirm_use_tx_patch']);view(state,(short,'after-confirm'),'trace','/confirm_use_tx_patch')
                    state=merge(state,x['child_1_trace']['step_f_new_nonce_replay']['chain_patch']);view(state,(short,'after-nonce'),'trace','/child_1_trace/step_f_new_nonce_replay/chain_patch')
                for i,s in enumerate(x.get('steps',[]),1):
                    if 'chain_patch' in s:
                        state=merge(state,s['chain_patch']);view(state,(short,'after-step-'+str(i)),'trace',f'/steps/{i}/chain_patch')
        print(short,'bytes',f.stat().st_size)
    print('CASE COUNTS',sorted(case_counts.items()))
    print('COVERAGE BY SERIALIZED SNAPSHOT OR MATERIALIZED TRACE STATE:',sorted(coverage.items()))
    print('OBSERVATION COUNTS',sorted(observations.items()))
    for k in sorted(violations):
        print(k,'distinct cases',len(badcases[k]),'distinct states',len(examples[k]),'example',violations[k][:2])
    if output is not None:output.write_text(json.dumps({str(k):{'case_count':len(badcases[k]),'case_ids':sorted(badcases[k]),'snapshots':len(examples[k]),'examples':violations[k]} for k in sorted(violations)},indent=1)+'\n')

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--json',type=Path,help='optional path for case-level observations')
    ap.add_argument('--self-check',action='store_true',help='run isolated in-memory instrument controls')
    args=ap.parse_args()
    if args.self_check:instrument_control()
    else:scan(args.json)
