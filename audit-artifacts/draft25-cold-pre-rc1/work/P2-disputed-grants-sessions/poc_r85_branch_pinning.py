#!/usr/bin/env python3
"""P2-02: which branches of the reference R8.5 pool check (`_pool_ok_against`, tools/seallink_ref.py) are pinned by any canonical row?

Usage: python -P -s poc_r85_branch_pinning.py [<checkout>]

Builds source-level variants of `check_whole_parent_budget_r85` and runs every canonical shard/matrix row that carries a
delegating grant (89 rows) under each variant. A variant that changes zero canonical outcomes = an unpinned branch.
  V1 'no-cover -> empty-sum':  final `return True` (no matched pcap carries (kind,resource,unit)) -> `return pval <= 0`
  V2 'other-window -> empty-sum': js_kru branch (pcap carries same (kind,resource,unit) only under other windows) -> `return pval <= 0`
  V3 'no scope widening':        scope = matched_js always (never widen to all parent capabilities)
  V4 'drop sibling-window pools': branch 1 no longer requires a pool entry for every window of the covering pcaps
  V5 'drop branch-1 sum':        branch 1 no longer enforces pool_max(q) <= sum(pcap.q.max)
"""
import json, os, re, sys, inspect, textwrap
C = sys.argv[1] if len(sys.argv) > 1 else '/home/agent/seallink-spec-d25-cold-1fd89b-p2'
sys.path.insert(0, os.path.join(C, 'tools'))
import build_security_suite as b
import build_refusal_matrix as rm
import seallink_ref as sl

ORIG = sl.check_whole_parent_budget_r85
SRC = textwrap.dedent(inspect.getsource(ORIG))
def variant(name, old, new):
    assert SRC.count(old) == 1, (name, old)
    ns = dict(sl.__dict__)
    exec(compile(SRC.replace(old, new), f'<{name}>', 'exec'), ns)
    return ns['check_whole_parent_budget_r85']
V = {
    'V1 no-cover->empty-sum': variant('V1', "                )\n            return True\n", "                )\n            return pval <= 0\n"),
    'V2 other-window->empty-sum': variant('V2', "            if js_kru:\n                return any(", "            if js_kru:\n                return pval <= 0\n                return any("),
    'V3 no-scope-widening': variant('V3', "scope = matched_js if (matched_js and any(kru in pcap_windows[j] for j in matched_js)) else all_js", "scope = matched_js"),
    'V4 drop-sibling-window-pools': variant('V4', "                return all(\n                    (kru[0], kru[1], kru[2], w_r) in pools\n                    for j in js_q", "                return True or all(\n                    (kru[0], kru[1], kru[2], w_r) in pools\n                    for j in js_q"),
    'V5 drop-branch1-sum': variant('V5', "                if pval > sum(pcap_quotas[j][qk] for j in js_q):\n                    return False\n", ""),
}
rows = []
for f in ('security-conformance-01-wire-identity-origin.json', 'security-conformance-02-logs-contracts-spv.json', 'security-conformance-03-grants-sessions-modules.json'):
    lines = {}
    for i, ln in enumerate(open(os.path.join(C, 'vectors', f)), 1):
        mm = re.search(r'"id":\s*"([^"]+)"', ln)
        if mm and mm.group(1) not in lines: lines[mm.group(1)] = i
    for c in json.load(open(os.path.join(C, 'vectors', f)))['cases']:
        if '"delegate"' in json.dumps(c['inputs']):
            rows.append((f'S{f[22]}:{lines.get(c["id"])}', c['id'], lambda c=c: b.execute_security_case(c), (c['expected_verdict'], c['expected_refusal'])))
for i, c in enumerate(json.load(open(os.path.join(C, 'vectors', 'refusal-coverage-matrix.json')))['cases']):
    if '"delegate"' in json.dumps(c['inputs']):
        rows.append((f'M#{i}', c['code'], lambda c=c: rm.execute_matrix_case(c), ('REFUSE', c['expected_refusal'])))
base = {}
for tag, cid, fn, exp in rows:
    base[tag] = fn()
print(f'rows with a delegating grant: {len(rows)}')
summary = {}
for vn, vf in V.items():
    sl.check_whole_parent_budget_r85 = vf
    try:
        diffs = [(tag, cid, base[tag], fn()) for tag, cid, fn, exp in rows]
    finally:
        sl.check_whole_parent_budget_r85 = ORIG
    diffs = [d for d in diffs if d[2] != d[3]]
    summary[vn] = diffs
    print(f'{vn:32s}: canonical outcomes changed = {len(diffs)}')
    for d in diffs: print('     ', d)
unpinned = [k for k, v in summary.items() if not v]
if unpinned:
    print(f'RESULT: CONFIRMED {len(unpinned)} of {len(V)} R8.5 pool-check branches are pinned by no canonical row: {", ".join(unpinned)}')
    sys.exit(0)
print('RESULT: NOT-CONFIRMED every R8.5 branch variant changes at least one canonical outcome'); sys.exit(1)
