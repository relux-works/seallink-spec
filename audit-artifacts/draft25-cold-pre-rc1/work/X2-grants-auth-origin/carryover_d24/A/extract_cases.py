#!/usr/bin/env python3
"""Extract the NEW/CHANGED security-conformance cases of draft.24 (and the GONE draft.23 cases).
Inputs: vectors/security-conformance.json (HEAD) and `git show 945e99c:vectors/security-conformance.json`.
The case id list is taken from the lead's row-diff file (ids only; no verdicts are used as input)."""
import json, re, subprocess, sys, os
W = os.path.dirname(os.path.abspath(__file__))
diff = open('audit-artifacts/draft24-cold-pre-rc1/work/lead/runs/ndjson_d23_vs_d24_rowdiff.txt').read().splitlines()
new_ids, gone_ids, changed_ids = [], [], []
sec = None
for ln in diff:
    if ln.startswith('## NEW'): sec='new'; continue
    if ln.startswith('## GONE'): sec='gone'; continue
    if ln.startswith('## CHANGED'): sec='changed'; continue
    if 'security-conformance.json' not in ln: continue
    if sec=='new':
        new_ids.append(ln.split()[2])
    elif sec=='gone':
        gone_ids.append(ln.split()[1])
    elif sec=='changed':
        m = re.search(r"'security-conformance.json', '([^']+)'", ln); changed_ids.append(m.group(1))
print('new', len(new_ids), 'changed', len(changed_ids), 'gone', len(gone_ids))
d24 = json.load(open('vectors/security-conformance.json'))
print('top keys', list(d24.keys())[:20] if isinstance(d24, dict) else type(d24))
cases = d24['cases'] if isinstance(d24, dict) and 'cases' in d24 else d24
idx = {c['id']: (i, c) for i, c in enumerate(cases)}
out = {'new': {}, 'changed': {}, 'order': {}}
for cid in new_ids + changed_ids:
    i, c = idx[cid]
    out['new' if cid in new_ids else 'changed'][cid] = c
    out['order'][cid] = i
json.dump(out, open(os.path.join(W, 'cases_d24.json'), 'w'), indent=1, sort_keys=True)
# all case ids in file order (for ordering checks), plus runner/module per id
json.dump([[c['id'], c.get('runner'), c.get('module'), c.get('expected_verdict'), c.get('expected_refusal')] for c in cases], open(os.path.join(W, 'all_ids_d24.json'), 'w'))
del d24, cases, idx
raw = subprocess.run(['git', 'show', '945e99c:vectors/security-conformance.json'], capture_output=True, check=True).stdout
d23 = json.loads(raw); del raw
cases23 = d23['cases'] if isinstance(d23, dict) and 'cases' in d23 else d23
idx23 = {c['id']: c for c in cases23}
out23 = {'gone': {cid: idx23[cid] for cid in gone_ids}, 'changed_d23': {cid: idx23[cid] for cid in changed_ids}}
# also d23 versions of any new id that existed (should be none)
out23['present_in_d23'] = [cid for cid in new_ids if cid in idx23]
json.dump(out23, open(os.path.join(W, 'cases_d23.json'), 'w'), indent=1, sort_keys=True)
json.dump([[c['id'], c.get('runner'), c.get('module'), c.get('expected_verdict'), c.get('expected_refusal')] for c in cases23], open(os.path.join(W, 'all_ids_d23.json'), 'w'))
print('present_in_d23', out23['present_in_d23'])
