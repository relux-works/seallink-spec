"""Parse vectors/security-conformance.json ONCE and write:
 - index.tsv: id, runner, module, verdict, refusal, rules, note (all cases)
 - e3_cases.jsonl: full case objects for the E3 runners
Run from repo root. Output dir = argv[1] (default scratch)."""
import json, sys, os, collections
out = sys.argv[1] if len(sys.argv) > 1 else '/tmp/claude-1001/s/447856876254/scratchpad/e3'
os.makedirs(out, exist_ok=True)
RUNNERS = {"statement","owner_command","auth_upgrade","auth_challenge","invocation","single_use_seal","bearer_session",
           "session_lifecycle","migration","federation","assent","contract_assents","credential","journal_cas_fence",
           "multi_step_journal","journal_entry_wire","replay_journal_tamper","continuity","cert_entry_proof","set_entry",
           "member_entry_proof","name_resolve","raw_wire","two_phase_commit","commit_edge","single_use_anti_dos"}
doc = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
cases = doc['cases']
print('total_cases', doc.get('total_cases'), 'len', len(cases))
cnt = collections.Counter(c['runner'] for c in cases)
with open(os.path.join(out, 'index.tsv'), 'w') as f:
    for i, c in enumerate(cases):
        f.write('\t'.join([str(i), c['id'], c['runner'], c.get('module',''), str(c.get('expected_verdict')),
                           str(c.get('expected_refusal')), ','.join(c.get('rules', [])),
                           (c.get('note') or c.get('description') or '').replace('\t',' ').replace('\n',' ')]) + '\n')
n = 0
with open(os.path.join(out, 'e3_cases.jsonl'), 'w') as f:
    for i, c in enumerate(cases):
        if c['runner'] in RUNNERS:
            c = dict(c); c['_index'] = i
            f.write(json.dumps(c, sort_keys=True) + '\n'); n += 1
print('e3 cases written', n)
for r, k in sorted(cnt.items()):
    print(f'{r}\t{k}')
