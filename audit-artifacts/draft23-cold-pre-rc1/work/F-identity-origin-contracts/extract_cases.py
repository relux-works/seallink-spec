"""Parse vectors/security-conformance.json ONCE and dump slice-F cases to a gz JSONL
(scratchpad) plus an index log. Clean-room: reads only vector data."""
import json, gzip, sys, collections, os
SC = 'vectors/security-conformance.json'
OUT = sys.argv[1] if len(sys.argv) > 1 else '/tmp/claude-1001/s/276296953222/scratchpad/F/fcases.jsonl.gz'
doc = json.load(open(SC))
cases = doc['cases']
cnt = collections.Counter(c['runner'] for c in cases)
print('total_cases', doc.get('total_cases'), len(cases))
for r, n in sorted(cnt.items(), key=lambda x: -x[1]):
    print(f'  {r:28s} {n}')
F_RUNNERS = {'origin_status','assent','contract_assents','termination','statement','credential','init_verifier',
             'issuer_role','set_entry','cert_entry_proof','member_entry_proof','owner_command','name_resolve',
             'historical_rereg','verdict','notary_act'}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
n = 0
with gzip.open(OUT, 'wt') as f:
    for i, c in enumerate(cases):
        if c['runner'] in F_RUNNERS:
            c2 = dict(c); c2['_idx'] = i
            f.write(json.dumps(c2, sort_keys=True) + '\n'); n += 1
print('wrote', n, 'slice-F cases to', OUT)
