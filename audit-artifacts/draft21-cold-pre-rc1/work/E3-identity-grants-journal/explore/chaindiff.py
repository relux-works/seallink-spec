import json,sys
cid=sys.argv[1]; a=int(sys.argv[2]); b=int(sys.argv[3])
def flat(o,p=''):
    out={}
    if isinstance(o,dict):
        for k,v in o.items(): out.update(flat(v,p+'/'+k))
    elif isinstance(o,list):
        for i,v in enumerate(o): out.update(flat(v,p+'/'+str(i)))
    else: out[p]=o
    return out
for line in open('/tmp/claude-1001/s/447856876254/scratchpad/e3/e3_cases.jsonl'):
    c=json.loads(line)
    if c['id']!=cid: continue
    st=c['inputs']['steps']
    A=flat(st[a].get('chain',{})); B=flat(st[b].get('chain',{}))
    for k in sorted(set(A)|set(B)):
        if A.get(k)!=B.get(k):
            print(k, '|', str(A.get(k))[:100], '->', str(B.get(k))[:100])
