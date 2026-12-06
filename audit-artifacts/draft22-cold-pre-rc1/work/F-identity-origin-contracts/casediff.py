"""Flattened structural diff of two security cases (slice F helper). Usage: casediff.py ID_A ID_B [--cases GZ]"""
import sys, json, gzip, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases

def flat(o, p='', out=None):
    out = {} if out is None else out
    if isinstance(o, dict):
        for k, v in o.items(): flat(v, p + '/' + k, out)
    elif isinstance(o, list):
        for i, v in enumerate(o): flat(v, p + '[%d]' % i, out)
    else:
        out[p] = o
    return out

def load(ids, gz=None):
    res = {}
    if gz:
        for line in gzip.open(gz, 'rt', encoding='utf-8'):
            c = json.loads(line)
            if c['id'] in ids: res[c['id']] = c
    else:
        for c in iter_security_cases():
            if c['id'] in ids: res[c['id']] = c
    return res

if __name__ == '__main__':
    a, b = sys.argv[1], sys.argv[2]
    gz = sys.argv[sys.argv.index('--cases') + 1] if '--cases' in sys.argv else None
    cs = load({a, b}, gz)
    fa, fb = flat(cs[a]), flat(cs[b])
    for k in sorted(set(fa) | set(fb)):
        if fa.get(k, '<absent>') != fb.get(k, '<absent>'):
            print(k, '\n   A:', str(fa.get(k, '<absent>'))[:160], '\n   B:', str(fb.get(k, '<absent>'))[:160])
