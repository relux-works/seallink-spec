"""Recompute archived provenance from bytes, without importing repository Python."""
from pathlib import Path
import hashlib, json
from io import BytesIO

def h(data):return hashlib.sha256(data).digest()

def parse_raw(raw):
    b=BytesIO(raw)
    def take(n):
        d=b.read(n);assert len(d)==n
        return d
    def compact():
        a=take(1)[0];return a if a<253 else int.from_bytes(take({253:2,254:4,255:8}[a]),'little')
    def string():return take(compact())
    version=take(4);w=raw[4:6]==b'\x00\x01'
    if w: take(2)
    start=b.tell(); nin=compact()
    for _ in range(nin):
        take(36);string();take(4)
    outs=[]
    for _ in range(compact()):outs.append((int.from_bytes(take(8),'little'),string()))
    body=raw[start:b.tell()]
    if w:
        for _ in range(nin):
            for _ in range(compact()):string()
    lock=take(4);assert not b.read()
    return h(h(version+body+lock))[::-1].hex(),outs

def push(raw,pos):
    op=raw[pos];pos+=1
    if op<=75:n=op
    else:
        size={76:1,77:2,78:4}[op];n=int.from_bytes(raw[pos:pos+size],'little');pos+=size
    assert pos+n<=len(raw)
    return raw[pos:pos+n],pos+n

def scan():
    folder=Path('conformance/traces-regtest')
    data=json.loads((folder/'observed-traces.json').read_bytes())
    for line in (folder/'SHA256SUMS').read_text().splitlines():
        digest,name=line.split('  ');assert h((folder/name).read_bytes()).hex()==digest;print('manifest',name,digest)
    script_files={'tools/nc_rpc_adapter.py','tools/seallink_ref.py','tools/seallink_verifier.py','conformance/traces-regtest/run_traces_regtest.py'}
    expected=script_files|{'registry/opreturn-actions.json','conformance/schemas/chainview.schema.json'}|{p.as_posix() for p in Path('schemas').glob('*.schema.json')}
    assert set(data['artifact_sha256'])==expected==set(data['artifact_content_sha256']) and len(expected)==21
    tag=b'v1.0.0-draft.24'; url=b'https://seallink.org/releases/'
    for key in sorted(expected):
        raw=Path(key).read_bytes();norm=raw
        if key.startswith(('schemas/','conformance/schemas/')):
            root=json.loads(raw)['$id'].encode();assert url+tag+b'/' in root and raw.count(root)==1
            norm=norm.replace(root,root.replace(url+tag+b'/',url+b'<RELEASE_TAG>/'))
            if key.startswith('conformance/schemas/'):norm=norm.replace(url+tag+b'/schemas/',url+b'<RELEASE_TAG>/schemas/')
            json.loads(norm)
        elif key.startswith('registry/'):
            before=b'"version": "'+tag[1:]+b'"';assert raw.count(before)==1
            norm=norm.replace(before,b'"version": "<RELEASE_VERSION>"');json.loads(norm)
        assert data['artifact_sha256'][key]==h(raw).hex()
        assert data['artifact_content_sha256'][key]==h(norm).hex()
    print('raw and normalized artifact manifests: 21 + 21 matches')
    proofs=data['live_opreturn_provenance'];assert set(proofs)=={f'0x{v:02x}' for v in range(1,21) if v!=6}
    for k,item in proofs.items():
        txid,outs=parse_raw(bytes.fromhex(item['raw_tx_hex']));assert txid==item['txid']
        value,script=outs[item['vout']];assert value==0 and script[:1]==b'\x6a'
        magic,seq=push(script,1);message,end=push(script,seq)
        assert magic==b'SLNK'+bytes([int(k,16)]) and message[0]==1 and end==len(script)
        assert item['observation']=='confirmed' and item['block_height']<=data['final_tip_height']
        print('raw action',k,txid,item['vout'])
    def walk(x):
        if isinstance(x,dict):
            if 'op_nop_raw_tx_hex' in x:yield x
            for v in x.values():yield from walk(v)
        elif isinstance(x,list):
            for v in x:yield from walk(v)
    [nop]=walk(data);tid,outs=parse_raw(bytes.fromhex(nop['op_nop_raw_tx_hex']))
    assert tid==nop['op_nop_txid'];script=outs[0][1];assert script[0]==0x53
    _,off=push(script,1);_,off=push(script,off)
    assert script[off:off+3]==b'\x61\x00\x14' and len(script)==off+23
    print('persisted OP_NAME_UPDATE with one OP_NOP before native P2WPKH:',tid)
    print('raw proof types',len(proofs),'recorded total action observations',sum(data['live_opreturn_action_counts'].values()),'recorded final tip',data['final_tip_height'])
    assert data['final_tip_height']==1375

if __name__=='__main__': scan()
