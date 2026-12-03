#!/usr/bin/env python3
"""Clean-check (not a finding): differential fuzz of sl.verify_namecoin_auxpow against an independent transcription of
Namecoin Core nc28.0 CheckProofOfWork(header) + CAuxPow::check (own tx deserializer, SetCompact flags, signed nVersion).
Expected output: DISAGREEMENTS: 0 over 20,000 randomized/mutated regtest cases."""
import sys,struct,random,hashlib,collections
import os as _os, sys as _sys
_d = _os.path.dirname(_os.path.abspath(__file__))
while not _os.path.exists(_os.path.join(_d, "tools", "seallink_verifier.py")):
    _d = _os.path.dirname(_d)
W = _d
_sys.dont_write_bytecode = True
sys.path.insert(0,W+'/tools')
import seallink_ref as sl
def dsha(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()
POWLIMIT=(1<<255)-1  # regtest 7fff..ff
def set_compact(n):
    size=n>>24; word=n&0x007fffff
    val = word>>(8*(3-size)) if size<=3 else word<<(8*(size-3))
    neg = word!=0 and (n&0x00800000)!=0
    ovf = word!=0 and (size>34 or (word>0xff and size>33) or (word>0xffff and size>32))
    return val,neg,ovf
def check_pow(hash_le,nbits):
    t,neg,ovf=set_compact(nbits)
    if neg or t==0 or ovf or t>POWLIMIT: return False
    return int.from_bytes(hash_le,'little')<=t
def read_cs(b,o):
    f=b[o]
    if f<253: return f,o+1
    if f==253:
        v=struct.unpack('<H',b[o+1:o+3])[0]
        if v<253: raise ValueError
        return v,o+3
    if f==254:
        v=struct.unpack('<I',b[o+1:o+5])[0]
        if v<0x10000: raise ValueError
        return v,o+5
    v=struct.unpack('<Q',b[o+1:o+9])[0]
    if v<0x100000000: raise ValueError
    return v,o+9
def deser_tx(b):
    """Bitcoin Core UnserializeTransaction (witness allowed); returns (vin scriptSigs, txid) or raises."""
    o=4; allow=True
    def rd_vin(o):
        n,o=read_cs(b,o); vin=[]
        for _ in range(n):
            if o+36>len(b): raise ValueError
            o+=36; l,o=read_cs(b,o)
            if o+l+4>len(b): raise ValueError
            vin.append(b[o:o+l]); o+=l+4
        return vin,o
    def rd_vout(o):
        n,o=read_cs(b,o); c=0
        for _ in range(n):
            if o+8>len(b): raise ValueError
            o+=8; l,o=read_cs(b,o)
            if o+l>len(b): raise ValueError
            o+=l; c+=1
        return c,o
    vin_start=o
    vin,o=rd_vin(o); flags=0
    if len(vin)==0 and allow:
        if o>=len(b): raise ValueError
        flags=b[o]; o+=1
        if flags!=0:
            vin_start=o
            vin,o=rd_vin(o); nout,o=rd_vout(o)
    else:
        nout,o=rd_vout(o)
    body_end=o
    haswit=False
    if (flags&1) and allow:
        flags^=1
        for _ in vin:
            n,o=read_cs(b,o)
            for _ in range(n):
                l,o=read_cs(b,o)
                if o+l>len(b): raise ValueError
                o+=l; haswit=True
        if not haswit: raise ValueError  # Superfluous witness record
    if flags: raise ValueError
    if o+4!=len(b): raise ValueError       # JSON field carries exactly one tx
    txid=dsha(b[:4]+b[vin_start:body_end]+b[o:o+4])
    return vin,txid
def merkle(h,branch,idx):
    if idx==-1: return bytes(32)
    for s in branch:
        h=dsha(s+h) if idx&1 else dsha(h+s); idx>>=1
    return h
def expected_index(nonce,cid,h):
    r=nonce&0xffffffff; r=(r*1103515245+12345)&0xffffffff; r=(r+cid)&0xffffffff; r=(r*1103515245+12345)&0xffffffff
    return r%(1<<h)
def model(hdr,aux):
    ver=struct.unpack('<i',hdr[0:4])[0]; nbits=struct.unpack('<I',hdr[72:76])[0]
    is_legacy = ver==1
    if not is_legacy and (ver>>16)!=1: return False
    if not (ver & 0x100): return None  # non-auxpow header: not this function's domain
    par=bytes.fromhex(aux['parent_header_hex']); pver=struct.unpack('<i',par[0:4])[0]
    if pver & 0x100: return False
    if not check_pow(dsha(par),nbits): return False
    # CAuxPow::check
    if (pver>>16)==1: return False
    cb=aux['chain_branch']
    if len(cb)>30: return False
    size=aux['chain_merkle_size']; nonce=aux['chain_merkle_nonce']
    try: vin,txid=deser_tx(bytes.fromhex(aux['parent_coinbase_hex']))
    except (ValueError,IndexError,struct.error): return False
    if merkle(txid,[bytes.fromhex(x)[::-1] for x in aux['coinbase_branch']],0)!=par[36:68]: return False
    if not vin: return False
    ss=vin[0]
    # wire model: chain index := expected index for the proof's (nonce,size); size must be 1<<len
    if size!=(1<<len(cb)): return False
    idx=expected_index(nonce,1,len(cb))
    root=merkle(dsha(hdr),[bytes.fromhex(x)[::-1] for x in cb],idx)[::-1]
    magic=b'\xfa\xbe\x6d\x6d'
    pch=ss.find(magic); pc=ss.find(root)
    if pc<0: return False
    if pch>=0:
        if ss.find(magic,pch+1)!=-1: return False
        if pch+4!=pc: return False
    else:
        if pc>20: return False
    pc+=32
    if len(ss)-pc<8: return False
    nsz,nn=struct.unpack('<II',ss[pc:pc+8])
    if nsz!=(1<<len(cb)): return False
    if idx!=expected_index(nn,1,len(cb)): return False
    if nn!=nonce: return False   # SealLink wire carries (size, nonce) instead of nChainIndex: must equal the coinbase values
    return True
random.seed(2026)
def build():
    depth=random.choice([0,0,1,2,3])
    nonce=random.randrange(1<<32)
    hdr=struct.pack('<I',0x00010104)+random.randbytes(32)+random.randbytes(32)+struct.pack('<III',1795220000,0x207fffff,random.randrange(1<<32))
    idx=expected_index(nonce,1,depth)
    cur=dsha(hdr); branch=[]; i=idx
    for _ in range(depth):
        s=random.randbytes(32); branch.append(s[::-1].hex()); cur=dsha(s+cur) if i&1 else dsha(cur+s); i>>=1
    root=cur[::-1]
    pre=random.choice([b'\x03abc', b'\x03abc'+b'\xfa\xbe\x6d\x6d', random.randbytes(random.randrange(0,25)), random.randbytes(random.randrange(0,25))+b'\xfa\xbe\x6d\x6d'])
    ss=pre+root+struct.pack('<II',1<<depth,nonce)+random.randbytes(random.randrange(0,6))
    nout=random.choice([0,1,2])
    cbtx=struct.pack('<I',1)+b'\x01'+bytes(32)+b'\xff\xff\xff\xff'+bytes([len(ss)])+ss+b'\xff\xff\xff\xff'+bytes([nout])+b''.join(struct.pack('<Q',5)+b'\x01\x51' for _ in range(nout))+bytes(4)
    txid=dsha(cbtx); cbb=[]; m=txid
    for _ in range(random.choice([0,0,1,3])):
        s=random.randbytes(32); cbb.append(s[::-1].hex()); m=dsha(m+s)
    par=struct.pack('<I',random.choice([1,2,0x20000000,0x20000004]))+random.randbytes(32)+m+struct.pack('<III',1795220000,0x1d00ffff,random.randrange(1<<32))
    return hdr,{'parent_header_hex':par.hex(),'parent_coinbase_hex':cbtx.hex(),'coinbase_branch':cbb,'chain_branch':branch,'chain_merkle_nonce':nonce,'chain_merkle_size':1<<depth}
def mutate(hdr,aux):
    aux=dict(aux); aux['coinbase_branch']=list(aux['coinbase_branch']); aux['chain_branch']=list(aux['chain_branch'])
    k=random.randrange(14)
    hb=bytearray(hdr)
    def flip(hexs):
        b=bytearray(bytes.fromhex(hexs)); i=random.randrange(len(b)); b[i]^=1<<random.randrange(8); return bytes(b).hex()
    if k==0: aux['parent_header_hex']=flip(aux['parent_header_hex'])
    elif k==1: aux['parent_coinbase_hex']=flip(aux['parent_coinbase_hex'])
    elif k==2: aux['chain_merkle_nonce']=(aux['chain_merkle_nonce']+random.choice([1,-1,7]))&0xffffffff
    elif k==3: aux['chain_merkle_size']=random.choice([1,2,4,8,16,aux['chain_merkle_size']*2])
    elif k==4 and aux['chain_branch']: aux['chain_branch'][0]=flip(aux['chain_branch'][0])
    elif k==5: hb[random.randrange(80)]^=1<<random.randrange(8)
    elif k==6: # parent version tricks
        p=bytearray(bytes.fromhex(aux['parent_header_hex'])); p[0:4]=struct.pack('<I',random.choice([0x00010004,0x00000101,0x20000100,0x00010104,0x80010000,0xffffffff,0x0001ffff])); aux['parent_header_hex']=bytes(p).hex()
    elif k==7: # header version tricks
        hb[0:4]=struct.pack('<I',random.choice([0x00010104,0x00020104,0x00000104,0x00010100,0x00010101,0x80010104,0x00010004,0x00000101,1]))
    elif k==8: # nbits tricks
        hb[72:76]=struct.pack('<I',random.choice([0x207fffff,0x20800000,0x1d00ffff,0x00000000,0x2100ffff,0x207ffffe,0x03000001,0x01003456,0x04923456,0x227fffff,0x2000ffff]))
    elif k==9 and aux['coinbase_branch']: aux['coinbase_branch'].pop()
    elif k==10: aux['chain_branch']=aux['chain_branch']+['%064x'%random.getrandbits(256)]
    elif k==11: # duplicate magic / move root
        b=bytes.fromhex(aux['parent_coinbase_hex']); aux['parent_coinbase_hex']=b.replace(b'\x03abc',b'\x03\xfa\xbe\x6d',1).hex()
    return bytes(hb),aux
stats=collections.Counter(); bad=[]
for it in range(20000):
    hdr,aux=build()
    if random.random()<0.75: hdr,aux=mutate(hdr,aux)
    m=model(hdr,aux)
    if m is None: stats['skip-nonaux']+=1; continue
    r=sl.verify_namecoin_auxpow(hdr.hex(),aux,network='regtest',height=700)
    stats[(m,r)]+=1
    if m!=r and len(bad)<5: bad.append((hdr.hex(),aux,m,r))
print(dict(stats)); print('DISAGREEMENTS:',sum(v for k,v in stats.items() if isinstance(k,tuple) and k[0]!=k[1]))
for b in bad: print(b)
