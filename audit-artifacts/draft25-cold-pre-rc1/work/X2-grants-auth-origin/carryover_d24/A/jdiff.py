import json, sys
def leaves(o, p=''):
    if isinstance(o, dict):
        if not o: yield p, '{}'
        for k, v in o.items(): yield from leaves(v, f'{p}/{k}')
    elif isinstance(o, list):
        if not o: yield p, '[]'
        for i, v in enumerate(o): yield from leaves(v, f'{p}[{i}]')
    else: yield p, json.dumps(o)
def diff(a, b, maxn=200, width=160):
    la, lb = dict(leaves(a)), dict(leaves(b))
    out = []
    for k in sorted(set(la) | set(lb)):
        if la.get(k) != lb.get(k):
            out.append((k, (la.get(k) or '<absent>')[:width], (lb.get(k) or '<absent>')[:width]))
    return out
