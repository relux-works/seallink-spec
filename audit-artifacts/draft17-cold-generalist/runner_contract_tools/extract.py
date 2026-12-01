# Extract a smaller per-runner subset of security-conformance.json for fast iteration
import json, sys, os
root = sys.argv[1]; outdir = sys.argv[2]
d = json.load(open(f'{root}/vectors/security-conformance.json'))
os.makedirs(outdir, exist_ok=True)
by = {}
for c in d['cases']:
    by.setdefault(c['runner'], []).append(c)
for r, cs in by.items():
    json.dump(cs, open(f'{outdir}/{r}.json', 'w'))
print({r: len(cs) for r, cs in by.items()})
m = json.load(open(f'{root}/vectors/refusal-coverage-matrix.json'))
json.dump(m['cases'], open(f'{outdir}/_matrix.json', 'w'))
