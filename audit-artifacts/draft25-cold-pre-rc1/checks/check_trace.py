"""Independently verify persisted artifact digests, txids, indexed action bytes and OP_NOP witness."""
import hashlib,io,json,re
from pathlib import Path
from collections import Counter
def sha(x):return hashlib.sha256(x).hexdigest()
def decode(raw):
 stream=io.BytesIO(bytes.fromhex(raw))
 def rd(n):
  b=stream.read(n);assert len(b)==n;return b
 def vlen():
  n=rd(1)[0];return n if n<253 else int.from_bytes(rd(1<<(n-252)),'little')
 def field():return rd(vlen())
 a=stream.getvalue();ver=rd(4)
 wit=a[4:6]==b'\x00\x01'
 if wit:rd(2)
 start=stream.tell();ni=vlen()
 for _ in range(ni):rd(36);field();rd(4)
 no=vlen();out=[(int.from_bytes(rd(8),'little'),field()) for _ in range(no)]
 end=stream.tell()
 if wit:
  for _ in range(ni):
   for j in range(vlen()):field()
 lock=rd(4);assert not stream.read(1);return hashlib.sha256(hashlib.sha256(ver+a[start:end]+lock).digest()).digest()[::-1].hex(),out
def pushed(s,i):
 n=s[i];i+=1
 if n in (76,77,78):
  w=1<<(n-76);n=int.from_bytes(s[i:i+w],'little');i+=w
 assert n<=len(s)-i
 return s[i:i+n],i+n
base=Path('conformance/traces-regtest');src=base/'observed-traces.json';d=json.loads(src.read_bytes());T='v1.0.0-draft.25';checks={}
for line in (base/'SHA256SUMS').read_text().splitlines():
 expected,name=line.split();checks[name]=sha((base/name).read_bytes());assert checks[name]==expected
raw=d['artifact_sha256'];content=d['artifact_content_sha256'];assert len(raw)==21 and raw.keys()==content.keys()
for f in raw:
 b=Path(f).read_bytes();assert sha(b)==raw[f]
 if f.endswith('.json'):
  if f.startswith('registry/'):
   old=b'"version": "'+T[1:].encode()+b'"';assert b.count(old)==1
   b=b.replace(old,b'"version": "<RELEASE_VERSION>"')
  else:
   key=b'https://seallink.org/releases/'+T.encode()+b'/';assert key in b
   assert json.loads(b)['$id'].startswith(key.decode())
   b=b.replace(key,b'https://seallink.org/releases/<RELEASE_TAG>/')
  json.loads(b)
 assert sha(b)==content[f],f
provenance=[]
for code,row in d['live_opreturn_provenance'].items():
 tid,outs=decode(row['raw_tx_hex']);vout=row['vout'];amount,s=outs[vout]
 assert tid==row['txid'] and amount==0 and s[0]==0x6a
 prefix,i=pushed(s,1);p,i=pushed(s,i)
 assert i==len(s) and prefix==b'SLNK'+bytes([int(code,16)]) and p[0]==1
 provenance.append(dict(action=code,txid=tid,vout=vout,block_height=row['block_height']))
assert {p['action'] for p in provenance}=={f'0x{i:02x}' for i in range(1,21) if i!=6}
def walk(x):
 if isinstance(x,dict):
  yield x
  for v in x.values():yield from walk(v)
 elif isinstance(x,list):
  for v in x:yield from walk(v)
records=[x for x in walk(d) if 'op_nop_raw_tx_hex' in x];assert len(records)==1
n=records[0];tid,outs=decode(n['op_nop_raw_tx_hex']);assert tid==n['op_nop_txid'];matches=[]
for j,(_,s) in enumerate(outs):
 if s and s[0]==0x53:
  name,off=pushed(s,1);value,off=pushed(s,off);sep=off
  while off<len(s) and s[off] in (0x61,0x6d,0x75):off+=1
  if s[sep:off]==b'\x61' and s[off:off+2]==b'\x00\x14' and len(s[off:])==22:matches.append(j)
assert matches
print(json.dumps(dict(manifest=checks,raw_21=raw,content_21=content,opreturn_evidence=provenance,declared_action_occurrences=sum(d['live_opreturn_action_counts'].values()),decoded_representatives=len(provenance),op_nop=dict(txid=tid,output_indices=matches),tip=d['final_tip_height'],node=d['node_meta'],traces=len([k for k in d if k.startswith('trace_')]),fresh_mining=False),indent=2))
