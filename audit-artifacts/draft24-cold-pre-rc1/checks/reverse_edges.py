"""Supplemental measurements of absent reverse-spend information and self-funded markers."""
import collections, contextlib, io, json
from pathlib import Path
import chain_read
counts=collections.Counter(); examples={}; old=chain_read.view
def check(c,key,kind,path):
 if kind in ('explicit-malformed','schema-invalid'):return
 txs=c.get('txs',{})
 for tid,t in txs.items():
  if t.get('confirmed_height') is None:continue
  for i in t.get('inputs',[]):
   prev=txs.get(i.get('prev_txid'),{}).get('outputs',{}).get(str(i.get('prev_vout')))
   if prev is not None and not prev.get('spent_by_txid'):
    label='confirmed inputs with known prevout and missing spender'
    counts[label,kind]+=1; examples.setdefault(label,[]).append([key,path,tid,i['prev_txid'],i['prev_vout'],prev.get('absent_from_utxo')])
 for n,l in [(n,l) for n,l in c.get('names',{}).items()]+[(n,l) for n,ls in c.get('name_registrations',{}).items() for l in ls]:
  for u in l.get('updates',[]):
   if u.get('op')!='NAME_FIRSTUPDATE':continue
   flag=str(u.get('firstupdate_self_funded','omitted')); counts['FIRSTUPDATE flag '+flag,kind]+=1
   t=txs.get(u.get('txid'),{})
   expected=chain_read.trailing(u['output_script_hex'],82); hits=[]
   for i in t.get('inputs',[]):
    po=txs.get(i.get('prev_txid'),{}).get('outputs',{}).get(str(i.get('prev_vout')),{})
    spk=po.get('script_pubkey_hex') or i.get('prevout_script_pubkey_hex') or ''
    if spk.startswith('51') and chain_read.trailing(spk,81)==expected:
     w=i.get('witness',[])
     bound=bool(expected and expected.startswith('0014') and len(w)==2 and len(w[0])>4 and w[0].startswith('30') and w[0].endswith('01'))
     hits.append(bound)
   if flag!='True' and hits:
    k='false/omitted with matching NAME_NEW script and '+('visible P2WPKH ALL witness' if any(hits) else 'other/unknown witness')
    counts[k,kind]+=1; examples.setdefault(k,[key,u['txid']])
chain_read.view=check
with contextlib.redirect_stdout(io.StringIO()):chain_read.scan(None)
print(json.dumps({'counts':{f'{k}: {kind}':n for (k,kind),n in sorted(counts.items())},'examples':examples},indent=2))
