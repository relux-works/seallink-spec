import json,sys,os
ids=sys.argv[1:]
maxlen=int(os.environ.get('MAXLEN','140'))
def chainsum(ch):
    if not isinstance(ch,dict): return ch
    s={k:ch[k] for k in ('tip_height','now','best_header_height','clock_watermark','tip_header_time','tip_first_sight','tip_median_time_past') if k in ch}
    s['names']={n:{'updates':len(v.get('updates',[])),'expired':v.get('expired')} for n,v in ch.get('names',{}).items()}
    s['n_txs']=len(ch.get('txs',{}))
    s['manifests']=list(ch.get('manifests',{}).keys())[:6]
    for k in ch:
        if k not in ('names','txs','blocks','manifests','comparison_peers','observation_bracket') and k not in s: s[k]=ch[k]
    return s
def trunc(o,key=None):
    if key in ('chain',) : return chainsum(o)
    if isinstance(o,dict): return {k:trunc(v,k) for k,v in o.items()}
    if isinstance(o,list): return [trunc(x) for x in o]
    if isinstance(o,str) and len(o)>maxlen: return o[:maxlen]+'…(%d)'%len(o)
    return o
for line in open('/tmp/claude-1001/s/447856876254/scratchpad/e3/e3_cases.jsonl'):
    c=json.loads(line)
    if c['id'] in ids:
        print(json.dumps(trunc(c),indent=1))
