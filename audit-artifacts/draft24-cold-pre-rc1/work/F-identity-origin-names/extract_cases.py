"""Parse vectors/security-conformance.json once; save slice-F-relevant cases (gzip JSON) for fast iteration.
Run from repo root: venv python -P -s <this>"""
import json, gzip, collections, sys, os
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cases_F.json.gz')
d = json.load(open('vectors/security-conformance.json'))
cases = d['cases']
print('total', len(cases), d.get('version'))
rc = collections.Counter()
for c in cases:
    rc[c.get('runner') or c.get('inputs', {}).get('runner') or '?'] += 1
print(rc.most_common(60))
keep_runners = {'origin_status', 'name_resolve', 'tier2_name_history', 'assent', 'statement', 'credential', 'owner_command',
                'termination', 'ward_approvals', 'admit', 'session_open', 'role_policy', 'issuer_role', 'artifact_ticket', 'chain_obs', 'seal', 'single_use_seal', 'invocation', 'session_lifecycle', 'bearer_session', 'contract_assents', 'notary_act', 'release', 'historical_rereg', 'opreturn_decode', 'migration', 'federation'}
keep = [c for c in cases if (c.get('runner') in keep_runners) or c['id'].startswith('d24-') or c['id'].startswith('d9-m5')]
json.dump(keep, gzip.open(OUT, 'wt'))
print('kept', len(keep), '->', OUT)
