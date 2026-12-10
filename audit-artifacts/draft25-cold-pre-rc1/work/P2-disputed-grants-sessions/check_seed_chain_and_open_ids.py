"""Sweep all shards + matrix + traces: op=open session-state entries (request_id vs session_id) and full-form seed chain fields. Usage: python -P -s check_seed_chain_and_open_ids.py [<checkout>]"""
"""Sweep: every session-state op=open entry (seed, replay entries, live append) — request_id vs session_id; full-form seed chain consistency."""
import json, sys, re, collections
C = sys.argv[1] if len(sys.argv) > 1 else '/home/agent/seallink-spec-d25-cold-1fd89b-p2'
sys.path.insert(0, C + '/tools')
import seallink_ref as sl
GEN = '000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770'
FILES = [('S1','security-conformance-01-wire-identity-origin.json'),('S2','security-conformance-02-logs-contracts-spv.json'),('S3','security-conformance-03-grants-sessions-modules.json'),('M','refusal-coverage-matrix.json'),
         ('T1','trace-01-mail-offline-revoke.json'),('T2','trace-02-guardian-succession-assent.json'),('T3','trace-03-delegation-pool-single-use.json'),('T4','trace-04-agent-guardian-intake.json')]
res = []; chain_bad = []
def seeds(o, path, out):
    if isinstance(o, dict):
        for k in ('initial_entries', 'entries'):
            if isinstance(o.get(k), list) and o[k] and all(isinstance(e, dict) and 'kind' in e and 'body' in e for e in o[k]):
                out.append((path + '/' + k, o, o[k]))
        for k, v in o.items(): seeds(v, path + '/' + k, out)
    elif isinstance(o, list):
        for v in o: seeds(v, path + '[]', out)
for tag, f in FILES:
    try:
        txt = open(C + '/vectors/' + f).read()
    except FileNotFoundError:
        continue
    lines = txt.split('\n'); id2line = {}
    for i, ln in enumerate(lines, 1):
        mm = re.search(r'"id":\s*"([^"]+)"', ln)
        if mm and mm.group(1) not in id2line: id2line[mm.group(1)] = i
    d = json.loads(txt)
    cases = d.get('cases') or d.get('steps') or []
    if tag.startswith('T'):
        cases = [{'id': tag, 'inputs': d, 'runner': 'trace', 'module': None}]
    for idx, c in enumerate(cases):
        inp = c.get('inputs', {}); cid = c.get('id', '%s#%d:%s' % (tag, idx, c.get('code')))
        out = []; seeds(inp, '', out)
        for p, holder, ents in out:
            jid = holder.get('journal_id') or inp.get('journal_id')
            cs = holder.get('chain_scope') or inp.get('chain_scope') or ['main', GEN]
            try:
                cprev = sl.journal_commit_init(jid, cs[0], cs[1]) if jid else None
            except Exception:
                cprev = None
            for n, e in enumerate(ents, 1):
                b = e['body']
                if e['kind'] == 'session-state' and b.get('op') == 'open':
                    res.append({'shard': tag, 'line': id2line.get(cid), 'id': cid, 'runner': c.get('runner'), 'module': c.get('module'), 'where': p, 'pos': n,
                                'rid_eq_sid': b.get('request_id') == b.get('session_id'), 'expected': [c.get('expected_verdict'), c.get('expected_refusal')]})
                if 'prev_commitment' in e and cprev is not None:
                    full = {'body': b, 'journal_id': jid, 'kind': e['kind'], 'pos': n, 'prev_commitment': cprev, 'type': 'seallink-journal-entry/1'}
                    bad = [k for k in ('journal_id', 'pos', 'prev_commitment', 'type') if e.get(k) != full[k]]
                    if bad: chain_bad.append((tag, id2line.get(cid), cid, p, n, bad))
                    cprev = sl.journal_commit_step(cprev, full)
                elif cprev is not None:
                    full = {'body': b, 'journal_id': jid, 'kind': e['kind'], 'pos': n, 'prev_commitment': cprev, 'type': 'seallink-journal-entry/1'}
                    cprev = sl.journal_commit_step(cprev, full)
        for k, pk in (('append_kind', 'append_body'),):
            if inp.get(k) == 'session-state' and isinstance(inp.get(pk), dict) and inp[pk].get('op') == 'open':
                b = inp[pk]
                res.append({'shard': tag, 'line': id2line.get(cid), 'id': cid, 'runner': c.get('runner'), 'module': c.get('module'), 'where': '/' + pk, 'pos': None,
                            'rid_eq_sid': b.get('request_id') == b.get('session_id'), 'expected': [c.get('expected_verdict'), c.get('expected_refusal')]})
        if c.get('runner') == 'journal_entry_wire' and inp.get('kind') == 'session-state' and inp.get('body', {}).get('op') == 'open':
            b = inp['body']
            res.append({'shard': tag, 'line': id2line.get(cid), 'id': cid, 'runner': c.get('runner'), 'module': c.get('module'), 'where': '/body', 'pos': None,
                        'rid_eq_sid': b.get('request_id') == b.get('session_id'), 'expected': [c.get('expected_verdict'), c.get('expected_refusal')]})
pass
print('session-state op=open entries found:', len(res), ' with request_id != session_id:', sum(1 for r in res if not r['rid_eq_sid']))
for r in res:
    print(' ', r['shard'], r['line'], r['id'], r['runner'], r['module'], r['where'], 'pos', r['pos'], 'EQ' if r['rid_eq_sid'] else 'MISMATCH', r['expected'])
print('full-form seed entries with journal_id/pos/prev_commitment/type inconsistent with replay:', len(chain_bad))
for x in chain_bad[:30]: print(' ', x)
mism = [r for r in res if not r['rid_eq_sid']]
print(f"RESULT: CONFIRMED {len(mism)} op=open session-state entries (seed/replay/append) across {len({r['id'] for r in mism})} rows carry request_id != session_id" if mism else 'RESULT: NOT-CONFIRMED all op=open entries have request_id == session_id')
sys.exit(0 if mism else 1)
