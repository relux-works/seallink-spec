#!/usr/bin/env python3
"""Clean-check (not a finding): 1,500 structured mutations of the real nc28.0 regtest Tier-2 fixture
(conformance/traces-regtest/trace-07-tier2-spv-fixture.json): no uncaught exception; the only mutated pages that still
ADMIT differ in unauthenticated witness bytes of prevout_tx_hex (same txid) or in regtest-trivial parent-header PoW."""
import json,sys,copy,random,collections,time
import os as _os, sys as _sys
_d = _os.path.dirname(_os.path.abspath(__file__))
while not _os.path.exists(_os.path.join(_d, "tools", "seallink_verifier.py")):
    _d = _os.path.dirname(_d)
W = _d
_sys.dont_write_bytecode = True
sys.path.insert(0,W+'/tools')
import seallink_ref as sl, seallink_verifier as sv
f=json.load(open(W+'/conformance/traces-regtest/trace-07-tier2-spv-fixture.json'))
pg0=f['full_page']; tc=f['trusted_checkpoint']; pol=f['expected_final_owner_policy']
v=sv.Tier1Verifier(pinned_network='regtest',pinned_genesis=pg0['genesis'],enabled_modules=['core','artifact-notarization'])
assert v.verify_tier2_name_history_page(pg0,pol,trusted_checkpoint=tc).verdict=='ADMIT'
random.seed(1234)
res=collections.Counter(); exc=collections.Counter(); admits=[]
def mut_hex(h):
    b=bytearray(bytes.fromhex(h))
    k=random.choice(['flip','trunc','dup','ins','zero','ff'])
    if not b: return h
    i=random.randrange(len(b))
    if k=='flip': b[i]^=1<<random.randrange(8)
    elif k=='trunc': b=b[:i] if i>0 else b
    elif k=='dup': b=b[:i]+b[i:i+random.randrange(1,40)]+b[i:]
    elif k=='ins': b=b[:i]+bytes(random.randrange(256) for _ in range(random.randrange(1,9)))+b[i:]
    elif k=='zero': b[i]=0
    else: b[i]=0xff
    return bytes(b).hex()
t0=time.time(); N=1500
for it in range(N):
    pg=copy.deepcopy(pg0)
    kind=random.random()
    if kind<0.6:
        u=random.choice(pg['updates']); fld=random.choice(['tx_hex','prevout_tx_hex','coinbase_tx_hex','block_header_hex'])
        u[fld]=mut_hex(u[fld]); where='upd.'+fld
    elif kind<0.8:
        h=random.choice(pg['headers']); fld=random.choice(['parent_header_hex','parent_coinbase_hex'])
        h['auxpow'][fld]=mut_hex(h['auxpow'][fld]); where='aux.'+fld
    elif kind<0.9:
        h=random.choice(pg['headers']); h['header_hex']=mut_hex(h['header_hex']); where='hdr'
    else:
        u=random.choice(pg['updates']); fld=random.choice(['txid_branch','wtxid_branch','coinbase_merkle_branch','wtxid_coinbase_branch'])
        if u[fld]: u[fld][random.randrange(len(u[fld]))]=mut_hex(u[fld][0]); where='br.'+fld
    try:
        r=v.verify_tier2_name_history_page(pg,pol,trusted_checkpoint=tc)
        res[(r.verdict,r.refusal_code)]+=1
        if r.verdict=='ADMIT' and pg!=pg0: admits.append(where)
    except Exception as e:
        exc[(type(e).__name__,where)]+=1
print(N,'mutations in %.1fs'%(time.time()-t0)); print(dict(res)); print('EXCEPTIONS',dict(exc)); print('ADMIT after mutation:',collections.Counter(admits))
