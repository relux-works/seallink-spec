import json, os, hashlib
W = os.path.dirname(os.path.abspath(__file__))
_D = None
def cases():
    global _D
    if _D is None:
        _D = json.load(open(os.path.join(W, 'cases_d24.json')))
    return _D
def case(cid):
    d = cases()
    return d['new'].get(cid) or d['changed'].get(cid)
def short(o, depth=0, maxd=3, slen=70):
    if isinstance(o, dict):
        if depth >= maxd: return '{...%d keys}' % len(o)
        return {k: short(v, depth + 1, maxd, slen) for k, v in o.items()}
    if isinstance(o, list):
        if depth >= maxd: return '[...%d]' % len(o)
        return [short(v, depth + 1, maxd, slen) for v in o[:8]] + (['...+%d' % (len(o) - 8)] if len(o) > 8 else [])
    if isinstance(o, str) and len(o) > slen: return o[:slen] + '…(%d)' % len(o)
    return o
def jcs(o):
    return json.dumps(o, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
def sha(b): return hashlib.sha256(b).hexdigest()
def htag(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()
