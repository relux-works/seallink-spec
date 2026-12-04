"""Read-only, independent audit of published ChainViews. Run at the tagged root."""
import collections
import copy
import hashlib
import json
from pathlib import Path
from jsonschema import Draft202012Validator
from referencing import Registry, Resource


def read(p):
    return json.loads(Path(p).read_bytes())


schemas = [read(p) for g in ("schemas/*.json", "conformance/schemas/*.json") for p in Path(".").glob(g)]
store = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas)
abi = Draft202012Validator(read("conformance/schemas/chainview.schema.json"), registry=store)
cache = {}
totals = collections.Counter()
samples = {}
contexts = collections.defaultdict(collections.Counter)


def inspect(c):
    issues = {}
    def issue(k, v):
        issues.setdefault(k, v)
    err = next(abi.iter_errors(c), None)
    if err:
        issue("schema", str(err.json_path))
    tip = c.get("tip_height"), c.get("tip_hash")
    bracket = c.get("observation_bracket") or {}
    for k in ("start", "end"):
        end = bracket.get(k) or {}
        if (end.get("height"), end.get("hash")) != tip:
            issue("bracket", k)
    mtp = collections.defaultdict(set)
    if isinstance(tip[0], int) and isinstance(c.get("tip_median_time_past"), int):
        mtp[tip[0]].add(c["tip_median_time_past"])
    for h,t in (c.get("block_times") or {}).items():
        if h.isdigit(): mtp[int(h)].add(t)
    def stamp(o):
        if isinstance(o.get("confirmed_height"), int) and isinstance(o.get("block_time"),int):
            mtp[o["confirmed_height"]].add(o["block_time"])
    for lineage in [*(c.get("names") or {}).values(), *(l for a in (c.get("name_registrations") or {}).values() for l in a)]:
        for u in lineage.get("updates", []): stamp(u)
    txs = c.get("txs") or {}
    for tid, tx in txs.items():
        stamp(tx)
        h = tx.get("confirmed_height")
        for idx, out in (tx.get("outputs") or {}).items():
            spender = out.get("spent_by_txid")
            if not spender: continue
            if spender not in txs:
                issue("spender-outside-view", (tid,idx,spender)); continue
            s = txs[spender]
            if not any((i.get("prev_txid"),str(i.get("prev_vout"))) == (tid, idx) for i in s.get("inputs", [])):
                issue("reverse-unwitnessed", (tid,idx,spender))
            sh = s.get("confirmed_height")
            if isinstance(sh,int) and isinstance(h,int) and sh < h: issue("height", (h,sh))
            if isinstance(sh,int) and h is None and tx.get("in_mempool"): issue("mempool-parent",tid)
        for i in tx.get("inputs", []):
            pid, vout = i.get("prev_txid"), str(i.get("prev_vout"))
            if pid not in txs: continue  # ChainView is sparse.
            parent = txs[pid]
            ph = parent.get("confirmed_height")
            if isinstance(h,int) and isinstance(ph,int) and h < ph: issue("height",(ph,h))
            if isinstance(h,int) and ph is None and parent.get("in_mempool"): issue("mempool-parent",pid)
            out = (parent.get("outputs") or {}).get(vout)
            if out is not None and out.get("spent_by_txid") != tid:
                issue("forward-confirmed" if isinstance(h,int) else "forward-unconfirmed",(pid,vout,tid))
    heights = sorted(mtp)
    for h in heights:
        if len(mtp[h]) != 1: issue("mtp-conflict", (h, sorted(mtp[h])))
    for a,b in zip(heights,heights[1:]):
        if max(mtp[a]) > min(mtp[b]): issue("mtp-decrease",(a,b))
    # Even sparse observations must permit six newer timestamps above each old median.
    for i,b in enumerate(heights):
        for a in heights[:i]:
            if min(mtp[b])-max(mtp[a]) < (b-a)//6:
                issue("mtp-unminable", (a,max(mtp[a]),b,min(mtp[b]))); break
    return issues


def audit(c, label, ctx):
    key = hashlib.sha256(json.dumps(c,sort_keys=True,separators=(",",":")).encode()).digest()
    if key not in cache: cache[key] = inspect(c)
    totals[ctx] += 1
    for kind, witness in cache[key].items():
        contexts[ctx][kind] += 1
        samples.setdefault((ctx,kind), (label,witness))


def walk(x, path, ctx):
    if isinstance(x,list):
        for i,v in enumerate(x): walk(v,f"{path}/{i}",ctx)
    elif isinstance(x,dict):
        verdict = x.get("expected_verdict",x.get("want_verdict"))
        if verdict: ctx = "admit" if verdict.startswith("ADMIT") else verdict.lower()
        for k,v in x.items():
            if k in ("chain","initial_chain_state","chain_state") and isinstance(v,dict):
                audit(v,path+"/"+k,ctx)
            elif k != "chain_patch": walk(v,path+"/"+k,ctx)


def merge(base, patch):
    if not isinstance(patch,dict): return copy.deepcopy(patch)
    result = copy.deepcopy(base) if isinstance(base,dict) else {}
    for k,v in patch.items():
        if v is None: result.pop(k,None)
        else: result[k] = merge(result.get(k),v)
    return result


for path in sorted(Path("vectors").glob("*.json")):
    d = read(path)
    if "cases" in d:
        for case in d["cases"]:
            walk(case,path.name+"/"+(case.get("id") or case["code"]),"refuse" if case.get("expected_refusal") else "other")
    else:
        walk(d,path.name,"trace")
    for fixture in d.get("negative_chainview_schema_fixtures", []):
        assert not abi.is_valid(fixture["object"]), fixture["id"]
        totals["explicit-invalid-ABI-controls"] += 1
    state = d.get("initial_chain_state")
    if state:
        patches = [(f"step-{i}",s["chain_patch"]) for i,s in enumerate(d.get("steps",[]),1) if "chain_patch" in s]
        if "confirm_use_tx_patch" in d:
            patches.extend([("confirm_use_tx_patch",d["confirm_use_tx_patch"]),("new_nonce",d["child_1_trace"]["step_f_new_nonce_replay"]["chain_patch"])])
        for name, patch in patches:
            state = merge(state,patch); audit(state,path.name+"/"+name,"trace-patched")
print("Counts include repeated snapshots; cache unique:",len(cache))
for ctx,n in sorted(totals.items()):
    print(ctx,n,dict(sorted(contexts[ctx].items())))
    for (group,kind),sample in sorted(samples.items()):
        if group==ctx: print(" ",kind,*sample)
