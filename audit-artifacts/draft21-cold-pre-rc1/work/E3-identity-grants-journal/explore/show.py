import json,sys
ids=set(sys.argv[1:])
maxlen=int(__import__('os').environ.get('MAXLEN','300'))
skip=set((__import__('os').environ.get('SKIP','chain')).split(','))
def trunc(o,depth=0):
    if isinstance(o,dict):
        return {k:(('<%d keys>'%len(v)) if (k in skip and isinstance(v,dict)) else trunc(v,depth+1)) for k,v in o.items()}
    if isinstance(o,list):
        return [trunc(x,depth+1) for x in o]
    if isinstance(o,str) and len(o)>maxlen:
        return o[:maxlen]+'...(%d)'%len(o)
    return o
for line in open('/tmp/claude-1001/s/447856876254/scratchpad/e3/e3_cases.jsonl'):
    c=json.loads(line)
    if c['id'] in ids:
        print(json.dumps(trunc(c),indent=1))
