# prose-only rebuild of SPEC-03 §3.1 sparse masked salted Merkle set (no seallink_ref import)
import json, hashlib, struct
def sha(b): return hashlib.sha256(b).digest()
def H(tag, msg):
    t = sha(tag.encode()); return sha(t + t + msg)
def jcs(v):
    if isinstance(v, bool): return 'true' if v else 'false'
    if isinstance(v, int): return str(v)
    if isinstance(v, str):
        return '"' + v.replace('\\','\\\\').replace('"','\\"').replace('\n','\\n') + '"'
    if isinstance(v, list): return '[' + ','.join(jcs(x) for x in v) + ']'
    if isinstance(v, dict):
        return '{' + ','.join(jcs(k)+':'+jcs(v[k]) for k in sorted(v, key=lambda s: s.encode('utf-16-be'))) + '}'
    raise TypeError
def build(entries, D, seed):
    if not entries: return H("seallink-set-mask/1", seed + bytes([D]) + struct.pack('>Q', 0)), {}
    ld = [H(e['type'], jcs(e).encode()) for e in entries]
    slots = {}; occ=set()
    for d in sorted(ld):
        ctr=0
        while True:
            s = int.from_bytes(H("seallink-set-slot/1", seed + d + struct.pack('>I', ctr))[:8], 'big') & ((1<<D)-1)
            if s not in occ: occ.add(s); slots[d]=s; break
            ctr+=1
    lvl = {slots[d]: H("seallink-merkle-leaf/1", d) for d in ld}
    levels=[lvl]
    M = lambda level, prefix: H("seallink-set-mask/1", seed + bytes([level]) + struct.pack('>Q', prefix))
    for level in range(1, D+1):
        nxt={}
        for p in {i>>1 for i in levels[-1]}:
            l = levels[-1].get(2*p) or M(level-1, 2*p); r = levels[-1].get(2*p+1) or M(level-1, 2*p+1)
            nxt[p] = H("seallink-merkle-node/1", l + r)
        levels.append(nxt)
    return levels[D][0], slots
d=json.load(open('vectors/wire-jcs-and-hashes.json'))
for v in d['artifact_and_log_primitives']['salted_set_merkle_construction']:
    root, slots = build(v['entries'], v['depth'], bytes.fromhex(v['mask_seed_hex']))
    ok = root.hex() == v['root']
    # verify proofs by prose folding
    pok = True
    for pr in v['proofs']:
        cur = H("seallink-merkle-leaf/1", bytes.fromhex(pr['leaf_digest']))
        assert len(pr['steps']) == v['depth']
        for st in pr['steps']:
            h = bytes.fromhex(st['hash'])
            cur = H("seallink-merkle-node/1", h + cur) if st['side']=='L' else H("seallink-merkle-node/1", cur + h)
        pok &= cur.hex() == v['root'] == pr['root']
    print(v['id'], 'root match' if ok else 'ROOT MISMATCH', 'proofs ok' if pok else 'PROOF FAIL', list(slots.values()), v.get('slot_index'))

import sys
sys.dont_write_bytecode = True  # never write .pyc outside the work dir
sys.path.insert(0,'tools')
import seallink_ref as sl
base = d['artifact_and_log_primitives']['salted_set_merkle_construction'][1]['entries'][0]
mism=0
for D in (2,3,4,16):
    for n in (2,3,4,5,8):
        if n > (1<<D): continue
        ents=[]
        for i in range(n):
            e=dict(base); e['label']=f'k{i}'; e['salt']=hashlib.sha256(b'%d'%i).hexdigest(); ents.append(e)
        seed=hashlib.sha256(b'seed%d%d'%(D,n)).digest()
        r1,_=build(ents,D,seed)
        r2,_=sl.build_salted_set_merkle(ents, depth=D, mask_seed=seed)
        if r1.hex()!=r2: mism+=1; print('MISMATCH',D,n)
print('multi-entry prose-vs-ref mismatches:', mism)
