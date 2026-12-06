"""Extract slice-F runner cases from security-conformance.json (single parse) into a scratch gz file
and print per-runner verdict/refusal statistics."""
import json, gzip, sys, collections, os
sys.path.insert(0, os.path.dirname(__file__))
from fcommon import iter_security_cases, load_matrix
F_RUNNERS = {'origin_status','assent','contract_assents','termination','verdict','historical_rereg',
             'credential','notary_act','release','name_resolve','issuer_role','set_entry',
             'member_entry_proof','cert_entry_proof','statement','init_verifier'}
out = sys.argv[1]
cases = []
allstats = collections.Counter()
for c in iter_security_cases():
    allstats[c['runner']] += 1
    if c['runner'] in F_RUNNERS:
        cases.append(c)
with gzip.open(out, 'wt', encoding='utf-8') as g:
    for c in cases:
        g.write(json.dumps(c, sort_keys=True, separators=(',',':'), ensure_ascii=False) + '\n')
print('total security cases parsed:', sum(allstats.values()))
by = collections.defaultdict(collections.Counter)
for c in cases:
    by[c['runner']][(c['expected_verdict'], c['expected_refusal'])] += 1
for r in sorted(by):
    tot = sum(by[r].values())
    print(f'== {r}: {tot}')
    for (v, code), n in sorted(by[r].items(), key=lambda x: (-x[1], str(x[0]))):
        print(f'   {n:5d}  {v:16s} {code}')
m = load_matrix()
mc = [c for c in m.get('cases', []) if c.get('runner') in F_RUNNERS]
print('matrix cases in F runners:', len(mc))
for c in mc:
    print('   M', c['runner'], c['id'], c.get('expected_refusal'))
