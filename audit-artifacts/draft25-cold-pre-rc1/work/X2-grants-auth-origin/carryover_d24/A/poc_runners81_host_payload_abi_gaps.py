#!/usr/bin/env python3
"""A-05 PoC (clean-room; RUNNERS.md + runner-contract schema + vectors; no tools/ import).

Claim: RUNNERS.md:81 (D24-FIX-01) makes host payload/path inputs mandatory for digest/path-bound actions on six runners,
but the closed runner ABI cannot carry some of them (commit_edge: no raw_message_hex; SiblingRowStep: only raw_input_hex /
executed_resource_path; SessionLifecycleStep / bearer_session: no raw_message_hex), and three runners that also execute
verify_invocation (multi_step_journal, restart_recovery, single_use_anti_dos) are not listed at all (MultiStepJournalStep
lacks raw_message_hex, RestartStep lacks raw_body_hex/raw_brief_hex, single_use_anti_dos has no payload input).
No current vector exercises an inexpressible runner x action pair (no canonical row depends on it).
"""
import json, re, sys

NEED = {'agent/tool': 'raw_input_hex', 'mail/send': 'raw_body_hex', 'agent/brief': 'raw_brief_hex', 'agent/guardian-message': 'raw_message_hex'}

def props(dd):
    out = set()
    if isinstance(dd, dict):
        out |= set(dd.get('properties', {}))
        for k in ('allOf', 'anyOf', 'oneOf'):
            for x in dd.get(k, []): out |= props(x)
        for k in ('if', 'then', 'else'):
            if k in dd: out |= props(dd[k])
    return out

def main():
    r = open('vectors/RUNNERS.md', encoding='utf-8').read().splitlines()
    # X2 d25 adapter: locate the host-payload row by content (RUNNERS:81 in d24, :83 in d25) instead of a fixed index
    i81 = next(i for i, l in enumerate(r) if l.startswith('| `invocation`') and '`raw_input_hex`' in l.split('|')[2])
    l81 = r[i81]
    listed = re.findall(r'`([a-z_]+)`', l81.split('|')[1])
    print('RUNNERS:%d runners:' % (i81 + 1), listed)
    if 'Exact supported `(runner, action, host_field)` matrix' in l81:
        print('X2 d25: the row now declares an explicit supported (runner, action, host_field) matrix (D25-FIX-14 / L07):')
        print('   ', l81.split('Exact supported')[1].split('Omitting any mandatory')[0][:900])
    rows = {}
    for ln in r:
        m = re.match(r'^\| `([a-z_0-9]+)` \| (Security|Matrix|Both) \| (.*?) \| (.*?) \|', ln)
        if m: rows[m.group(1)] = set(re.findall(r'`([a-z_0-9]+)`', m.group(3) + ' ' + m.group(4)))
    sch = json.load(open('schemas/runner-contract.schema.json'))['$defs']
    step = {'sibling_rows_replay': props(sch['SiblingRowStep']), 'session_lifecycle': props(sch['SessionLifecycleStep']),
            'multi_step_journal': props(sch['MultiStepJournalStep']), 'restart_recovery': props(sch['RestartStep'])}
    gaps = []
    for runner in listed + ['multi_step_journal', 'restart_recovery', 'single_use_anti_dos']:
        carriers = step.get(runner) or rows.get(runner, set())
        for act, key in NEED.items():
            if key not in carriers:
                gaps.append((runner, act, key, runner in listed))
    for g in gaps: print('  cannot carry:', g)
    d = json.load(open('vectors/security-conformance.json'))
    used = set()
    for c in d['cases']:
        i = c['inputs']; rn = c['runner']
        for inv in [i.get('invocation'), i.get('good_invocation'), i.get('foreign_invocation'), i.get('post_restart_new_invocation')] + \
                   [s.get('invocation') for k in ('steps', 'pre_restart_steps', 'post_restart_steps') for s in (i.get(k) or []) if isinstance(s, dict)]:
            if isinstance(inv, dict): used.add((rn, inv.get('payload', inv).get('action')))
        for k in ('steps',):
            for s in i.get(k) or []:
                if isinstance(s, dict) and s.get('kind') == 'bearer_session': used.add((rn, s.get('action')))
        if rn == 'bearer_session': used.add((rn, i.get('action')))
    hit = [g for g in gaps if (g[0], g[1]) in used]
    print('vectors exercising an inexpressible runner x action pair:', hit)
    unlisted = [x for x in ('multi_step_journal', 'restart_recovery', 'single_use_anti_dos') if x not in listed]
    ok = bool(gaps) and not hit and bool(unlisted)
    print('RESULT:', 'CONFIRMED' if ok else 'NOT-CONFIRMED',
          f'- {len(gaps)} runner x action host-payload bindings cannot be expressed in the closed ABI; unlisted invoking runners {unlisted}; 0 canonical rows depend on them'
          if ok else '- gap not established')
    return 0 if ok else 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # noqa
        print('RESULT: NOT-CONFIRMED - error:', repr(e)); sys.exit(2)
