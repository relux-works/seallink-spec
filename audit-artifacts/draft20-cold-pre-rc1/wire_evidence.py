"""Read-only, independent wire-width, schema and recorded-transaction spot checks."""
import copy
import hashlib
from io import BytesIO
import json
from pathlib import Path
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

def load(p):
    return json.loads(Path(p).read_bytes())

def compact(obj):
    return json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()

def sha(data):
    return hashlib.sha256(data).digest()

def outputs_and_txid(raw):
    stream = BytesIO(raw)
    def take(n):
        v=stream.read(n)
        assert len(v)==n, "truncated"
        return v
    def number(n): return int.from_bytes(take(n),"little")
    def count():
        b=number(1)
        return b if b<253 else number({253:2,254:4,255:8}[b])
    version=take(4)
    segwit=raw[4:6]==b"\x00\x01"
    if segwit: take(2)
    start=stream.tell()
    n=count()
    for _ in range(n):
        take(36); take(count()); take(4)
    outputs=[(number(8),take(count())) for _ in range(count())]
    end=stream.tell()
    if segwit:
        for _ in range(n):
            for _ in range(count()): take(count())
    locktime=take(4)
    assert not stream.read(1)
    return outputs,sha(sha(version+raw[start:end]+locktime))[::-1].hex()

trace=load("conformance/traces-regtest/observed-traces.json")
for file,digest in trace["artifact_sha256"].items():
    assert sha(Path(file).read_bytes()).hex()==digest,file
print("artifact hashes:",len(trace["artifact_sha256"]))
actions={}
for code,entry in trace["live_opreturn_provenance"].items():
    outs,tid=outputs_and_txid(bytes.fromhex(entry["raw_tx_hex"]))
    value,script=outs[entry["vout"]]
    assert tid==entry["txid"] and value==0
    assert script[:6]==b"\x6a\x05SLNK" and script[6]==int(code,16)
    assert script[7]==len(script[8:]) and len(script)<=83
    actions[code]=len(script)
assert {int(x,16) for x in actions}==set(range(1,21))-{6}
print("raw exemplars, verified output script lengths:",actions)

schemas=[load(p) for g in ("schemas/*.json","conformance/schemas/*.json") for p in Path(".").glob(g)]
store=Registry().with_resources((s["$id"],Resource.from_contents(s)) for s in schemas)
records={r["type"]:r for r in load("registry/object-types.json")["types"]}
def validator(typ):
    path,sep,frag=records[typ]["schema"].partition("#")
    return Draft202012Validator({"$ref":load(path)["$id"]+sep+frag},registry=store)
def objects(x):
    if isinstance(x,list):
        for v in x: yield from objects(v)
    elif isinstance(x,dict):
        yield x
        for v in x.values(): yield from objects(v)
# Fixed-width placeholders test representability, not signatures or authorization.
keys=[f"{i:064x}" for i in range(1,33)]
ss={"policy":{"m":32,"pks":keys},"sigs":[{"pk":k,"sig":"11"*64} for k in keys]}
assert len(keys)==len(set(keys))
print("one 32-of-32 SignatureSet:",len(compact(ss)))
targets={"seallink-"+s+"/1" for s in ["end","log-revocation","log-reinstatement","grant","assent","statement","termination"]}
ward={"seallink-"+s+"/1" for s in ["grant","assent","statement","termination"]}
for orig in objects(load("vectors/security-conformance.json")["cases"]):
    typ=orig.get("payload",{}).get("type") if isinstance(orig.get("payload"),dict) else None
    if typ not in targets or (typ in ward and not orig.get("guardian_approvals")):continue
    obj=copy.deepcopy(orig)
    if typ in ward:
        sample=obj["guardian_approvals"][0]
        obj["guardian_approvals"]=[dict(sample,slot=i,guardian_name=f"id/g{i}",signatures=ss) for i in range(1,9)]
    else: obj["signatures"]=ss
    if not validator(typ).is_valid(obj):continue
    size=len(compact(obj));cap=records[typ]["max_bytes"]
    assert size<=cap
    print(typ,size,cap,cap-size)
    targets.remove(typ)
assert not targets,targets
page=load("conformance/traces-regtest/trace-07-tier2-spv-fixture.json")["full_page"]
v=validator(page["type"]);v.validate(page)
cap=records[page["type"]]["max_bytes"]
print("recorded full page",len(compact(page)),cap)
art=load("schemas/profile-artifact.schema.json")
for dn,field,limit in [("AuxPowProof","parent_coinbase_hex",2000000),("SegWitNameUpdateProof","tx_hex",800000),("LegacyFirstUpdateProof","prevout_tx_hex",800000)]:
    if dn not in art["$defs"]:
        dn,= [name for name,sub in art["$defs"].items() if field in sub.get("properties",{}) and "parent_header_hex" in sub["properties"]]
    sub=art["$defs"][dn]["properties"][field]
    assert sub["maxLength"]==limit
    field_v=Draft202012Validator(sub)
    assert field_v.is_valid("00"*(limit//2))
    assert not field_v.is_valid("00"*(limit//2+1))
    print(dn,field,limit,"hex chars: exact accepted, +1 byte rejected")
print("joint raw hex alone:",2_000_000+3*800_000,"vs page cap",cap)
