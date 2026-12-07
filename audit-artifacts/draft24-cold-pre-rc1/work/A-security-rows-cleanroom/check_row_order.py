#!/usr/bin/env python3
"""Task 5: RUNNERS §7.2 ordering check for security-conformance rows.
Derives the expected security-conformance row sequence from vectors/security-conformance.json (cases[] array order,
id = case.id, verdict = expected_verdict, refusal_code = expected_refusal or "") and the suite block position from
conformance/floor.json required_vector_suites (sorted). The canonical NDJSON is read ONLY to compare ordering."""
import json, os, sys
W = os.path.dirname(os.path.abspath(__file__))
ids = json.load(open(os.path.join(W, 'all_ids_d24.json')))  # [id, runner, module, verdict, refusal] in array order
floor = json.load(open('conformance/floor.json'))
suites = floor.get('required_vector_suites')
print('floor suites:', suites, 'sorted==given:', sorted(suites) == suites)
rows = [json.loads(l) for l in open('audit-artifacts/draft24-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson', encoding='utf-8')]
suite_seq = []
for r in rows:
    if not suite_seq or suite_seq[-1] != r['suite']: suite_seq.append(r['suite'])
print('suite block order in NDJSON:', suite_seq == sorted(suites), suite_seq)
sec = [r for r in rows if r['suite'] == 'security-conformance.json']
first = next(i for i, r in enumerate(rows) if r['suite'] == 'security-conformance.json')
derived = [(i[0], i[3], i[4] or '') for i in ids]
canon = [(r['id'], r['verdict'], r['refusal_code']) for r in sec]
print('security rows: derived', len(derived), 'canonical', len(canon))
mism = [(k, a, b) for k, (a, b) in enumerate(zip(derived, canon)) if a != b]
print('positional mismatches (id,verdict,code):', len(mism))
for m in mism[:10]: print('  ', m)
# new/changed rows positions
diffids = json.load(open(os.path.join(W, 'cases_d24.json')))['order']
bad = 0
for cid, idx in sorted(diffids.items(), key=lambda kv: kv[1]):
    line = first + idx + 1
    ok = canon[idx][0] == cid
    bad += (not ok)
print(f'new/changed rows checked: {len(diffids)}, at NDJSON line = first_sec_line + array_index: {len(diffids)-bad} ok, {bad} bad; first security line = {first+1}')
dup = len(canon) - len(set(c[0] for c in canon))
print('duplicate ids in security rows:', dup)
ok = (not mism) and bad == 0 and len(derived) == len(canon) and dup == 0
print('RESULT:', 'CONFIRMED' if ok else 'NOT-CONFIRMED', '- security-conformance rows follow cases[] array order (§7.2) and expected tuples match' if ok else '- ordering/tuple mismatch')
sys.exit(0 if ok else 1)
