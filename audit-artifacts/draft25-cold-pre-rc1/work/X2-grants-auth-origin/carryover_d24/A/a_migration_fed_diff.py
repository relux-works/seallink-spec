import json, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from jdiff import diff, leaves
W = os.path.dirname(os.path.abspath(__file__))
d = json.load(open('vectors/security-conformance.json'))
mig = [c for c in d['cases'] if c['runner'] == 'migration']
fed = [c for c in d['cases'] if c['runner'] == 'federation']
del d
new = json.load(open(os.path.join(W, 'cases_d24.json')))['new']
def nearest(target, pool, want_admit=True):
    ht = {hash(x) for x in leaves(target['inputs'])}
    best = None
    for c in pool:
        if c['id'] == target['id']: continue
        if want_admit and c['expected_verdict'] != 'ADMIT': continue
        sd = len(ht ^ {hash(x) for x in leaves(c['inputs'])})
        if best is None or sd < best[0]: best = (sd, c)
    return best[1]
for cid, pool in [('d24-fix12-f32-migration-accept-fencing-id-mismatch-refuse', mig), ('d24-fix12-f32-migration-ntfs-ads-colon-refuse', mig), ('d24-fix12-f32-migration-pk8-key-file-refuse', mig), ('d24-fix12-f33-federation-executor-key-mismatch-refuse', fed), ('d24-fix12-f33-federation-max-screening-cap-refuse', fed)]:
    t = new[cid]; s = nearest(t, pool)
    dd = diff(s['inputs'], t['inputs'], width=180)
    print('=====', cid, '<- nearest ADMIT', s['id'], 'ndiff', len(dd))
    for x in dd[:40]: print('  ', x)
