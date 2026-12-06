"""Archived evidence only; no external chain, reference tool, or RPC."""
import hashlib, json,re,struct,io
from pathlib import Path
h=lambda b:hashlib.sha256(b).hexdigest()
root=Path('conformance/traces-regtest')
d=json.loads((root/'observed-traces.json').read_bytes()); reg=json.loads(Path('registry/opreturn-actions.json').read_bytes())
actions={a['code']:a for a in reg['actions'] if a['status']=='decided'}
def parse(raw):
 buf=io.BytesIO(bytes.fromhex(raw))
 def take(n):
  b=buf.read(n);assert len(b)==n;return b
 def u(n):return int.from_bytes(take(n),'little')
 def n():
  b=u(1)
  if b<253:return b
  t=u({253:2,254:4,255:8}[b]);assert t>={253:253,254:65536,255:2**32}[b];return t
 version=take(4);mark=take(2);segwit=mark==b'\0\1'
 if not segwit:buf.seek(4)
 start=buf.tell();ni=n();assert ni>0
 for _ in range(ni):take(36);take(n());take(4)
 outs=[(u(8),take(n())) for _ in range(n())];end=buf.tell()
 if segwit:
  for _ in range(ni):
   for j in range(n()):take(n())
 lock=take(4);assert not buf.read()
 base=version+buf.getvalue()[start:end]+lock
 return hashlib.sha256(hashlib.sha256(base).digest()).digest()[::-1].hex(),outs
def frame(key,rec):
 tx,outs=parse(rec['raw_tx_hex']);assert tx==rec['txid'],'non-witness txid mismatch'
 val,script=outs[rec['vout']]
 assert val==0,'non-zero value'
 assert script.startswith(b'\x6a\x05SLNK') and len(script)>=9 and len(script)<=83 and script[7]==len(script)-8 and script[8]==1,'bad SLNK framing'
 assert sum(s.startswith(b'\x6a\x05SLNK') for v,s in outs)==1
 assert script[6]==int(key,16),'action differs'
 if key in ('0x0b','0x0c','0x13'):
  assert len(script)=={'0x0b':50,'0x0c':78,'0x13':82}[key] and script[-1]==0
  if key=='0x0b':assert int.from_bytes(script[41:49],'little')<=rec['block_height']
 else:
  loc=script[41];assert len(script)==(74 if loc else 42)
  assert f'0x{loc:02x}' in actions[key]['allowed_locators']
 assert rec['observation']=='confirmed' and 0<rec['block_height']<=d['final_tip_height']
 return len(script)
def artifacts():
 py={'conformance/traces-regtest/run_traces_regtest.py',*(f'tools/{p}.py' for p in ('nc_rpc_adapter','seallink_ref','seallink_verifier'))}
 sch={str(p) for p in Path('schemas').glob('*.schema.json')}; more={'conformance/schemas/chainview.schema.json','registry/opreturn-actions.json'}
 assert len(py)==4 and len(sch)==15 and py|more|sch==set(d['artifact_sha256'])==set(d['artifact_content_sha256'])
 tag=b'v1.0.0-draft.23'; bare=tag[1:]
 for p in sorted(py|more|sch):
  b=Path(p).read_bytes();assert h(b)==d['artifact_sha256'][p]; c=b
  if p.startswith('registry/'):
   a=b'"version": "'+bare+b'"';assert b.count(a)==1;c=b.replace(a,b'"version": "<RELEASE_VERSION>"')
  elif p not in py:
   pref=b'https://seallink.org/releases/'; exact=p.encode()
   a=b'"$id": "'+pref+tag+b'/'+exact+b'"';assert b.count(a)==1;c=b.replace(a,a.replace(tag,b'<RELEASE_TAG>'))
   if p.startswith('conformance/schemas/'):
    a=b'"$ref": "'+pref+tag+b'/';c=c.replace(a,a.replace(tag,b'<RELEASE_TAG>'))
  assert h(c)==d['artifact_content_sha256'][p],p
  if p not in py:json.loads(c)
 return len(py|more|sch)
def main():
 print('artifact maps: raw and normalized',artifacts())
 for row in (root/'SHA256SUMS').read_text().splitlines():
  dig,p=row.split('  ');assert h((root/p).read_bytes())==dig;print('manifest',p,dig)
 prov=d['live_opreturn_provenance'];assert set(prov)==set(actions)==set(d['live_opreturn_actions_covered'])==set(d['live_opreturn_action_counts'])
 assert d['live_opreturn_actions_count']==len(prov)==19
 print('raw archived representatives with witness excluded in txid; key, txid, vout, script bytes')
 for k,v in prov.items():print(k,v['txid'],v['vout'],frame(k,v))
 # Fail for the specific reason, not just a generic parse error.
 v=prov['0x01']
 try:frame('0x02',v)
 except AssertionError as e:assert str(e)=='action differs'
 else:raise AssertionError('missing negative control')
 print('negative control: mismatched action in otherwise valid record rejected')
 print('sum of observed aggregate counters',sum(d['live_opreturn_action_counts'].values()),'separately archived provenance records',len(prov))
 for k,v in d.items():
  if k.startswith('trace_'):print(k[:8],len(v['verdicts']),len(v.get('offline_supplementary_checks',[])))
 live=sum(len(v['verdicts']) for k,v in d.items() if k.startswith('trace_'));offline=sum(len(v.get('offline_supplementary_checks',[])) for k,v in d.items() if k.startswith('trace_'));assert (live,offline)==(111,4)
 tr9=next(v for k,v in d.items() if k.startswith('trace_09')); z=tr9['verdicts']['d23_fix04_live_cnamescript_op_nop_only_standard'];print('trace09 §9.6',z)
 assert z['verdict']=='ADMIT' and z['testmempoolaccept_allowed'] and not z['history_truncated'] and z['updates_count']==5
if __name__=='__main__':main()
