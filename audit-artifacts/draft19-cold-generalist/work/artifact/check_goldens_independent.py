#!/usr/bin/env python3
"""Clean-check (not a finding): independent re-computation of the published retarget goldens (arith_uint256-style),
CAuxPow::getExpectedIndex goldens, fsverity-sha256 goldens (+7 extra sizes, kernel-style level construction) and
artifact_target_id goldens."""
import json,sys,hashlib,struct
import os as _os, sys as _sys
_d = _os.path.dirname(_os.path.abspath(__file__))
while not _os.path.exists(_os.path.join(_d, "tools", "seallink_verifier.py")):
    _d = _os.path.dirname(_d)
W = _d
_sys.dont_write_bytecode = True
sys.path.insert(0,W+'/tools')
import seallink_ref as sl
L=json.load(open(W+'/vectors/ledger-scripts-and-opreturn.json'))
Wj=json.load(open(W+'/vectors/wire-jcs-and-hashes.json'))
a=Wj['artifact_and_log_primitives']
# independent retarget (C++-style 256-bit arithmetic emulation)
def set_compact(n):
    size=n>>24; word=n&0x007fffff
    return word>>(8*(3-size)) if size<=3 else word<<(8*(size-3))
def get_compact(t):
    size=(t.bit_length()+7)//8
    c = (t<<(8*(3-size))) if size<=3 else (t>>(8*(size-3)))
    if c & 0x00800000: c>>=8; size+=1
    return c | (size<<24)
ok=True
for g in L['namecoin_consensus_retargets']['mainnet_archival']:
    H=g['height']; last=H-1
    back=2016 if (last>=19200 and last+1>2016) else 2015
    anc=last-back
    span=g['prev_block_time']-g['epoch_start_time']
    span=max(1209600//4,min(1209600*4,span))
    t=set_compact(int(g['prev_bits_hex'],16)); t=(t*span)%(1<<256); t//=1209600
    lim=(1<<224)-1
    if t>lim: t=lim
    got='%08x'%get_compact(t)
    ref='%08x'%sl.compute_namecoin_next_bits(int(g['prev_bits_hex'],16),g['epoch_start_time'],g['prev_block_time'],network='main')
    print(H,'anc',anc,g['ancestor_height'],'span',span,'independent',got,'golden',g['expected_next_bits_hex'],'ref',ref, sl.namecoin_retarget_ancestor_height(H,network='main'))
    ok&=(got==g['expected_next_bits_hex']==ref and anc==g['ancestor_height'])
print('retarget goldens consistent:',ok)
# independent getExpectedIndex
def gei(nonce,cid,h):
    r=nonce&0xffffffff; r=(r*1103515245+12345)&0xffffffff; r=(r+cid)&0xffffffff; r=(r*1103515245+12345)&0xffffffff
    return r%(1<<h)
for g in a['auxpow_expected_index_goldens']:
    h=g['merkle_size'].bit_length()-1
    print(g['id'],gei(g['nonce'],g['chain_id'],h),g['expected_index'],sl.auxpow_expected_index(g['nonce'],g['chain_id'],g['merkle_size']))
# independent fsverity (kernel-style level construction)
def fsv(data):
    bs=4096; hpb=bs//32
    if len(data)==0: root=b'\0'*32
    else:
        blocks=[data[i:i+bs] for i in range(0,len(data),bs)]
        hashes=[hashlib.sha256(b+b'\0'*(bs-len(b))).digest() for b in blocks]
        while len(hashes)>1:
            nxt=[]
            for i in range(0,len(hashes),hpb):
                blk=b''.join(hashes[i:i+hpb]); blk+=b'\0'*(bs-len(blk)); nxt.append(hashlib.sha256(blk).digest())
            hashes=nxt
        root=hashes[0]
    desc=bytes([1,1,12,0])+b'\0'*4+struct.pack('<Q',len(data))+root+b'\0'*32+b'\0'*32+b'\0'*144
    assert len(desc)==256
    return hashlib.sha256(desc).hexdigest()
for g in a['fsverity_sha256_linux']:
    if 'data_hex' in g: data=bytes.fromhex(g['data_hex'])
    elif 'data_segments' in g: data=b''.join(bytes([s['byte']])*s['length'] for s in g['data_segments'])
    else: data=bytes([g['data_pattern']['byte']])*g['data_pattern']['length']
    print(g['id'],len(data),fsv(data)==g['digest']==sl.fsverity_sha256_digest(data))
for n in (1,4095,4096,4097,4096*128,4096*128+1,4096*129):
    dd=bytes((i*7+3)&0xff for i in range(n)); print(n, fsv(dd)==sl.fsverity_sha256_digest(dd))
for g in a['artifact_target_ids']:
    print(g['id'], sl.artifact_target_id(g['artifact_identity'])==g['target_id'])
import shutil; print('fsverity tool:',shutil.which('fsverity'))
