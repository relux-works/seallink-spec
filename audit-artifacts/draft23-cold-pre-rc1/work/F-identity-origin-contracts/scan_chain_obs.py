"""Task 1 (D23-FIX-09): apply the clean-room check_chain_observation (fobs.py) to every slice-F case and compare
with the expected outcome. Clean-room: vectors + text only. Usage: scan_chain_obs.py [fcases.jsonl.gz]"""
import sys, os, json, gzip, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fobs import check_chain_observation, CLASS_BOUND
from fcommon import iter_security_cases
src = sys.argv[1] if len(sys.argv) > 1 else None
cases = [json.loads(l) for l in gzip.open(src, 'rt')] if src else list(iter_security_cases())
RISK = {'verdict': 2}
CHAIN_CODES = {'CHAIN_OBSERVATION_VOID', 'CHAIN_MISMATCH', 'CHAIN_UNHEALTHY', 'CHAIN_NODE_DISAGREEMENT', 'CHAIN_CLOCK_ERROR', 'CHAIN_TIP_STALE'}
stats = collections.Counter(); bad = []; stale_os = []; agebins = collections.Counter(); objmm = []
MG = '000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770'
def obj_mismatch(o, pn, pg):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == 'network' and isinstance(v, str) and v != pn: return True
            if k == 'genesis' and isinstance(v, str) and v != pg: return True
            if k != 'chain' and obj_mismatch(v, pn, pg): return True
    elif isinstance(o, list):
        return any(obj_mismatch(x, pn, pg) for x in o)
    return False
for c in cases:
    r = c['runner']
    if r != 'origin_status':
        continue
    inp = c['inputs']; ch = inp.get('chain')
    pn = inp.get('pinned_network', 'main'); pg = inp.get('pinned_genesis', '000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770')
    first, fails, ta = check_chain_observation(ch, RISK.get(r, 1), pn, pg, inp.get('require_observation_bracket', True))
    exp = (c['expected_verdict'], c['expected_refusal'])
    stats['cases'] += 1
    if ta is not None:
        agebins['<=3600' if ta <= 3600 else '>3600'] += 1
    if ta is not None and ta > CLASS_BOUND[1]:
        stale_os.append((c['id'], ta, exp))
    if first is None:
        if exp[1] == 'CHAIN_MISMATCH' and obj_mismatch({k: v for k, v in inp.items() if k != 'chain'}, pn, pg):
            objmm.append(c['id'])   # SPEC-02 §1.2(3): object-level (network, genesis) binding, not chain observation
        elif exp[1] in CHAIN_CODES:
            bad.append((c['id'], 'expected chain code but text-observation passes', exp, fails, ta))
        else:
            stats['obs_pass_nonchain_expected'] += 1
    else:
        if exp == ('REFUSE', first):
            stats['obs_fail_matches'] += 1
        else:
            bad.append((c['id'], 'text-observation fails first=%s' % first, exp, fails, ta))
print('origin_status cases:', stats['cases'])
print('tip_age bins:', dict(agebins))
print('cases with tip_age > 3600 (Class 1 bound):', len(stale_os))
for s in stale_os: print('   ', s)
print('obs passes & non-chain expected:', stats['obs_pass_nonchain_expected'])
print('obs fails & expected == first chain code:', stats['obs_fail_matches'])
print('object-level (bundle) network/genesis CHAIN_MISMATCH rows (SPEC-02 §1.2(3), not observation):', len(objmm), objmm)
print('CONTRADICTIONS:', len(bad))
for b in bad: print('   ', b)
