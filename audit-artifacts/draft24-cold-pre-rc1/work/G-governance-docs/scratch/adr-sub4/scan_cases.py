import json, sys
from collections import Counter
path = sys.argv[1]
mods = Counter(); missing = []; n = 0; runners = Counter()
with open(path, 'r', encoding='utf-8') as f:
    for line in f:
        s = line.strip()
        if not s.startswith('{"'):
            continue
        s = s.rstrip(',')
        try:
            d = json.loads(s)
        except Exception as e:
            continue
        if 'id' not in d:
            continue
        n += 1
        m = d.get('module')
        if m is None:
            missing.append(d['id'])
        mods[m] += 1
        runners[d.get('runner')] += 1
print('cases', n)
print('modules', dict(mods))
print('missing', len(missing), missing[:10])
print('runners', len(runners))
