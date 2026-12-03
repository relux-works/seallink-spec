#!/usr/bin/env python3
"""Clean-check (not a finding): page-level mainnet retarget + epoch_start_time / next_header_checkpoint bookkeeping of
verify_tier2_name_history_page across two 2016-block boundaries and 7 page split points, against an independent model of
nc28.0 GetNextWorkRequired (H-2017 ancestor).  Header PoW is stubbed (mainnet difficulty cannot be mined in a test)."""
import sys,struct,random,copy
import os as _os, sys as _sys
_d = _os.path.dirname(_os.path.abspath(__file__))
while not _os.path.exists(_os.path.join(_d, "tools", "seallink_verifier.py")):
    _d = _os.path.dirname(_d)
W = _d
_sys.dont_write_bytecode = True
sys.path.insert(0,W+'/tools')
import seallink_ref as sl, seallink_verifier as sv
GEN="000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
# stub PoW only
sl.verify_namecoin_header_pow=lambda *a,**k: True
B=733824; start=B-7; end=B+2016+6
random.seed(7)
times={}; t=1724000000
for h in range(B-2017-2, end+1):
    t+=random.choice([300,500,600,700,900,1200]); times[h]=t
def setc(n):
    size=n>>24; word=n&0x007fffff
    return word>>(8*(3-size)) if size<=3 else word<<(8*(size-3))
def getc(t_):
    size=(t_.bit_length()+7)//8
    c=(t_<<(8*(3-size))) if size<=3 else (t_>>(8*(size-3)))
    if c&0x00800000: c>>=8; size+=1
    return c|(size<<24)
bits={start:0x1705d999}
hdrs={}; prev=b"\x11"*32
for h in range(start,end+1):
    if h>start:
        if h%2016==0:
            span=max(302400,min(4838400,times[h-1]-times[h-2017]))
            nt=min((1<<224)-1,(setc(bits[h-1])*span)//1209600); bits[h]=getc(nt)
        else: bits[h]=bits[h-1]
    hdr=struct.pack("<I",0x00010004)+prev+bytes(32)+struct.pack("<III",times[h],bits[h],h)
    hdrs[h]=hdr; prev=sl.dsha256(hdr)
def cp(h):
    # epoch_start_time for NEXT boundary after h
    nb=((h//2016)+1)*2016
    return {"height":h,"block_hash":sl.dsha256(hdrs[h])[::-1].hex(),"nbits_hex":"%08x"%bits[h],"epoch_start_time":times[nb-2017],"recent_11_times":[times[x] for x in range(h-10,h+1)]}
v=sv.Tier1Verifier(pinned_network='main',enabled_modules=['core','artifact-notarization'])
pol={"kind":"key","pk":sl.compressed_pubkey(sl.deterministic_privkey("x"))}
def page(a,b,mut=None):
    hs=[{"height":h,"header_hex":hdrs[h].hex()} for h in range(a,b+1)]
    if mut: mut(hs)
    return {"type":"seallink-tier2-name-history/1","network":"main","genesis":GEN,"name":"id/x","registration":{"txid":"aa"*32,"vout":0},"limit":1,"headers":hs,"updates":[],"has_more":True,"next_header_checkpoint":None}
def run(a,b,tc,mut=None):
    pg=page(a,b,mut)
    # first compute nhc via a probe: supply computed
    pg["next_header_checkpoint"]=cp(b)
    r=v.verify_tier2_name_history_page(pg,pol,trusted_checkpoint=tc,current_time=times[end]+100)
    return r
r=run(start,end,cp(start)); print('single page across two boundaries:',r.verdict,r.refusal_code, r.details.get('next_header_checkpoint',{}).get('epoch_start_time')==cp(end)['epoch_start_time'])
bad=0
for split in (B-2,B-1,B,B+1,B+2015,B+2016,B+2017):
    r1=run(start,split,cp(start))
    nhc=r1.details.get('next_header_checkpoint') if r1.verdict=='ADMIT' else None
    r2=run(split,end,nhc) if nhc else None
    ok=(r1.verdict=='ADMIT' and r2 is not None and r2.verdict=='ADMIT' and nhc==cp(split))
    bad+=0 if ok else 1
    print('split at',split,'p1',r1.verdict,r1.refusal_code,'| nhc==independent cp:',nhc==cp(split),'| p2',None if r2 is None else (r2.verdict,r2.refusal_code))
# negative: wrong bits at boundary B+2016
def wrongbits(hs):
    for e in hs:
        if e["height"]==B+2016:
            hb=bytearray(bytes.fromhex(e["header_hex"])); hb[72:76]=struct.pack("<I",bits[B+2015]); e["header_hex"]=bytes(hb).hex()
r=run(B+2010,B+2016,cp(B+2010),wrongbits); print('non-retargeted bits at boundary:',r.verdict,r.refusal_code)
# negative: checkpoint with wrong epoch_start_time (H-2016 instead of H-2017)
tc=cp(B-3); tc["epoch_start_time"]=times[B-2016]
r=run(B-3,B+2,tc); print('checkpoint epoch_start_time off-by-one (H-2016):',r.verdict,r.refusal_code)
print('BAD' if bad else 'ALL SPLITS OK')
