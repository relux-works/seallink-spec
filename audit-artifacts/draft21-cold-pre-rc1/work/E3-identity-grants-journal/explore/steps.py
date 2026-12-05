import json,sys
ids=set(sys.argv[1:])
for line in open('/tmp/claude-1001/s/447856876254/scratchpad/e3/e3_cases.jsonl'):
    c=json.loads(line)
    if c['id'] not in ids: continue
    print('#', c['id'], c['runner'], c.get('module'), c['expected_verdict'], c['expected_refusal'], c.get('rules'))
    print('  note:', c.get('note'))
    inp=c['inputs']
    print('  input keys:', sorted(inp.keys()))
    j=inp.get('journal')
    if isinstance(j,dict):
        print('  journal keys:', sorted(j.keys()), 'n_initial', len(j.get('initial_entries',[])))
        for e in j.get('initial_entries',[]):
            print('    init', e.get('kind'), json.dumps(e.get('body'))[:300])
        for k in ('sessions','closures','nonces','statement_heads','migrations_applied','manifest_heads'):
            if k in j: print('   ',k, json.dumps(j[k])[:600])
    for i,s in enumerate(inp.get('steps',[])):
        so=s.get('session_open') or {}
        p=so.get('payload',{}) if isinstance(so,dict) else {}
        extra={k:s[k] for k in s if k in ('want_verdict','want_refusal','expect_debit_count','expect_bearer_token','expect_zero_writes','expect_entries_delta','expect_closures_delta','token','bearer_token','action','target','slot_binding')}
        print(f'  step{i} kind={s["kind"]} label={s.get("label")} {json.dumps(extra)[:400]}')
        if p:
            print('     open.payload:', json.dumps({k:p[k] for k in p if k not in ('quotas',)})[:500])
        if 'chain' in s:
            ch=s['chain']; print('     step chain tip', ch.get('tip_height'), 'now', ch.get('now'), 'mempool_spends' in ch)
