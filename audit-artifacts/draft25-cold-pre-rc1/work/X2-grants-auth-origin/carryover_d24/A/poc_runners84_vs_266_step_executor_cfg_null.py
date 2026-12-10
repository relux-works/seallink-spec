#!/usr/bin/env python3
"""A-02 PoC (clean-room; vectors + normative text only; no tools/ import).

Claim: RUNNERS.md:84 (added in draft.24) says an explicit per-step `executor_cfg: null` is identical to omitting the key,
while RUNNERS.md:266 (session_lifecycle) says an explicit per-step `executor_cfg` overrides the top-level default
"including `null`".  Two canonical session_lifecycle rows (NDJSON 1687, 1967) pin SESSION_INVALID on a step whose
`executor_cfg` is null while the case supplies a non-empty top-level executor_cfg; that outcome exists only under the
:266 reading (SPEC-06:190 "mandatory `executor_cfg` (`SESSION_INVALID` if absent)").  Under :84 the step inherits the
top-level config.  In d17-mut-bearer-session-missing-executor-cfg-refuse the next step OMITS executor_cfg and differs
from the null step only in actual_message_meta.size_bytes (500 -> true) and the wanted code, so under :84 the null step
is the valid twin of a step that already passes every session/grant check.
"""
import json, subprocess, sys

def main():
    r24 = open('vectors/RUNNERS.md', encoding='utf-8').read().splitlines()
    r23 = subprocess.run(['git', 'show', '945e99c:vectors/RUNNERS.md'], capture_output=True, check=True).stdout.decode('utf-8')
    l84, l266 = r24[83], r24[265]
    s190 = open('spec/SPEC-06-grants-and-delegation.md', encoding='utf-8').read().splitlines()[189]
    a = ('per-step `executor_cfg`' in l84) and ('an explicit `null` value is identical to omitting that key' in l84)
    b = ('explicit per-step `executor_cfg` or `manifests` overrides top-level defaults, including `null`' in l266)
    c = 'mandatory `executor_cfg` (`SESSION_INVALID` if absent' in s190
    new84 = 'General `null` rule' not in r23
    print('RUNNERS:84 null==omitted for per-step executor_cfg:', a, '| new in draft.24:', new84)
    print('RUNNERS:266 explicit per-step null overrides top-level:', b)
    print('SPEC-06:190 absent executor_cfg -> SESSION_INVALID:', c)
    d = json.load(open('vectors/security-conformance.json'))
    by = {x['id']: x for x in d['cases']}
    dep = []
    for cid in ('d17-mut-bearer-session-missing-executor-cfg-refuse', 'd16-mut-session-executor-ref-all-refusal-paths'):
        case = by[cid]
        top = case['inputs'].get('executor_cfg')
        for k, s in enumerate(case['inputs']['steps']):
            if s.get('kind') == 'bearer_session' and 'executor_cfg' in s and s['executor_cfg'] is None:
                dep.append((cid, k, bool(top), s.get('want_verdict'), s.get('want_refusal')))
    print('steps with explicit executor_cfg:null + non-empty top-level executor_cfg:', dep)
    case = by['d17-mut-bearer-session-missing-executor-cfg-refuse']
    s1, s2 = case['inputs']['steps'][1], case['inputs']['steps'][2]
    diffkeys = sorted(set(k for k in set(s1) | set(s2) if s1.get(k, '<absent>') != s2.get(k, '<absent>')))
    meta_diff = {k for k in set(s1['actual_message_meta']) | set(s2['actual_message_meta']) if s1['actual_message_meta'].get(k) != s2['actual_message_meta'].get(k)}
    print('d17 step1 vs step2 differing top keys:', diffkeys, '| actual_message_meta differing members:', sorted(meta_diff))
    print('  step1:', 'executor_cfg' in s1 and s1['executor_cfg'], 'size_bytes', s1['actual_message_meta'].get('size_bytes'), 'want', s1.get('want_verdict'), s1.get('want_refusal'))
    print('  step2:', 'executor_cfg' in s2 and s2['executor_cfg'] or '<omitted>', 'size_bytes', s2['actual_message_meta'].get('size_bytes'), 'want', s2.get('want_verdict'), s2.get('want_refusal'))
    twin = set(diffkeys) <= {'executor_cfg', 'actual_message_meta', 'label', 'want_refusal'} and meta_diff == {'size_bytes'}
    try:
        for ln, row in enumerate(open('audit-artifacts/draft24-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson', encoding='utf-8'), 1):
            if any('"%s"' % x[0] in row for x in dep):
                print('canonical NDJSON (diagnostic only) line', ln, row.strip())
    except FileNotFoundError:
        pass
    ok = a and b and c and new84 and len(dep) == 2 and twin
    print('RESULT:', 'CONFIRMED' if ok else 'NOT-CONFIRMED',
          '- RUNNERS:84 (new) and :266 give opposite semantics for per-step executor_cfg:null; 2 canonical ADMIT rows (1687, 1967) exist only under :266'
          if ok else '- contradiction not established')
    return 0 if ok else 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # noqa
        print('RESULT: NOT-CONFIRMED - error:', repr(e)); sys.exit(2)
