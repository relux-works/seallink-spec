"""Reconstruct expected NDJSON (not a protocol verifier) and digest manifests from allowlisted files.

Run with Python 3.12+ from the root of the pinned, extracted input corpus.
The first argument selects a separate output directory.
"""
import hashlib
import json
from pathlib import Path
import re
import sys
from collections import Counter

out = Path(sys.argv[1])
out.mkdir(exist_ok=True)
tag = 'v1.0.0-draft.24'
sha = lambda b: hashlib.sha256(b).hexdigest()
raw = lambda p: Path(p).read_bytes()
get = lambda p: json.loads(raw(p))
lines = raw('CONFORMANCE.md').decode().splitlines()
normative = re.findall(r'`([^`]+)`', next(l for l in lines if l.startswith('   `CONFORMANCE.md`,')))
vectors = ['vectors/' + x for x in get('conformance/floor.json')['required_vector_suites']]
assert len(normative) == 41 and len(vectors) == 9
assert set(normative) | set(vectors) | {'conformance/floor.json', 'conformance/traces-regtest/SHA256SUMS'} == {p.as_posix() for p in Path('.').rglob('*') if p.is_file()}
assert all(not Path(p).is_symlink() for p in normative+vectors)
def norm(path, data, release=tag):
    txt=data.decode('utf-8')
    bare=release[1:]
    def repl(s,old,new):
        assert s.count(old)==1, path
        return s.replace(old,new)
    if path.endswith('.md'):
        txt=repl(txt, '\n- **Version:** `'+bare+'`\n','\n- **Version:** `<RELEASE_VERSION>`\n') if not txt.startswith('- **Version:** ') else repl(txt, '- **Version:** `'+bare+'`\n','- **Version:** `<RELEASE_VERSION>`\n')
        if path=='vectors/RUNNERS.md':
            first,sep,rest=txt.partition('\n')
            txt=repl(first,'(`'+release+'`)','(`<RELEASE_TAG>`)')+sep+rest
    elif path.startswith('registry/'):
        assert json.loads(txt)['version']==bare
        txt=repl(txt,'"version": "'+bare+'"','"version": "<RELEASE_VERSION>"')
    else:
        prefix='https://seallink.org/releases/'
        value=prefix+release+'/'+path
        assert json.loads(txt)['$id']==value
        txt,n=re.subn(r'("\$id"\s*:\s*")'+re.escape(value)+r'"',lambda m:m[1]+prefix+'<RELEASE_TAG>/'+path+'"',txt)
        assert n==1
        if path.startswith('conformance/schemas/'):
            txt=txt.replace('"'+prefix+release+'/schemas/','"'+prefix+'<RELEASE_TAG>/schemas/')
    if path.endswith('.json'): json.loads(txt)
    return txt.encode()
def manifest(name, entries):
    b=''.join(f'{p}:{sha(c)}\n' for p,c in sorted(entries)).encode()
    (out/(name+'.manifest')).write_bytes(b)
    return sha(b)
digests={}
for name,paths,conv in [('normative_tree_sha256',normative,lambda p,b:b),('normative_content_sha256',normative,norm),('vectors_tree_sha256',vectors,lambda p,b:b)]:
    digests[name]=manifest(name,((p,conv(p,raw(p))) for p in paths))
[(digests['live_traces_sha256'])]=[m[1] for l in raw('conformance/traces-regtest/SHA256SUMS').decode().splitlines() if (m:=re.fullmatch(r'([a-f0-9]{64})  observed-traces\.json',l))]
example='v0.0.0-example.1'
s_md=('- **Version:** `'+example[1:]+'`\n').encode()
s_schema=('{"$id":"https://seallink.org/releases/'+example+'/schemas/common.schema.json"}\n').encode()
mini=manifest('mini_golden',[('a.md',norm('a.md',s_md,example)),('b.json',norm('schemas/common.schema.json',s_schema,example))])
heading=sha(norm('vectors/RUNNERS.md',('# SealLink Conformance Vector Runner Contract (`'+example+'`)\n').encode()+s_md,example))
assert mini in '\n'.join(lines) and heading in '\n'.join(lines)

# A matched implementation's expected transcript. These ok=true flags are conditional;
# the observed implementation and all postconditions must be tested separately.
rows=[]
for path in vectors:
    suite=Path(path).name
    data=get(path)
    local=[]
    def add(key,verdict='PASS',code=''):
        assert bool(code)==(verdict=='REFUSE')
        local.append(dict(id=key,ok=True,refusal_code=code,suite=suite,verdict=verdict))
    def expect_row(key,x,default='PASS'):
        code=x.get('expected_refusal') or ''
        verdict=x.get('expected_verdict') or ('REFUSE' if code else default)
        add(key,verdict,code)
    if suite.startswith('constraints-'):
        for sec,items in data.items():
            if not isinstance(items,list):continue
            for x in items:
                k=sec+'#'+x['id']
                if x.get('expected') is False and sec=='predicate_matches':add(k,'FAIL')
                elif x.get('expected') is False and sec=='predicate_narrowing':add(k,'REFUSE','GRANT_CHILD_WIDER')
                else:expect_row(k,x)
    elif suite.startswith('ledger-'):
        for sec,items in data.items():
            if isinstance(items,list):
                for x in items:expect_row(sec+'#'+x['id'],x)
            elif sec=='merkle_batch_0x02':
                add(sec+'#root')
                for i,_ in enumerate(items['proofs']):add(f'{sec}#proof-{i}')
                add(sec+'#negative_tampered_proof','REFUSE','CHAIN_FRAME_INVALID')
            elif sec=='namecoin_consensus_retargets':
                for x in items['mainnet_archival']:add(sec+'#'+str(x['height']))
            elif sec=='namecoin_prefix_scripts':
                for sub,arr in items.items():
                    for x in arr:expect_row(sec+'.'+sub+'#'+x['id'],x)
    elif suite.startswith(('security-','refusal-')):
        for x in data['cases']:expect_row(x.get('id',x.get('code')),x)
    elif suite.startswith('trace-'):
        prefix=suite[:8]+'#step-'
        def tr(x):expect_row(prefix+str(len(local)+1),x)
        def refuse(code):tr(dict(expected_refusal=code))
        if suite.startswith(('trace-01','trace-04')):
            for x in data['steps']:
                if 'expected_seal_refusal' in x:refuse(x['expected_seal_refusal'])
                else:tr(x)
        elif suite.startswith('trace-02'):
            for x in data['assent_verdicts']+[data['co_tenant_same_role_contract']]:tr(x)
            for name,key in [('branch_a_timely_0x10_cancel_restores_b1','expected_cancelled_b2_refusal'),('branch_b_post_delay_recovery_promotes_b3','expected_superseded_b1_refusal')]:
                x=data['name_recovery_positive_traces'][name]
                tr(x);refuse(x[key])
        else:
            for name,x in sorted(data['child_1_trace'].items()):
                if name.startswith('step_'):
                    tr(dict(expected_verdict=x['expected_verdict_after_restart']) if 'expected_verdict_after_restart' in x else x)
            tr(data['atomic_quota_rollback'])
            for k in ('first_observation_refusal','subsequent_request_refusal'):refuse(data['child_2_issuer_revocation'][k])
    else:
        for sec,x in data.items():
            if isinstance(x,list):
                for item in x:
                    key=sec+'#'+item['id']
                    if sec in ('fido2_wire_checks','ed25519_speccheck') and item['expected_valid']==False:
                        add(key,'REFUSE',item.get('expected_refusal','WIRE_SIGNATURE'))
                    else:expect_row(key,item)
            elif sec=='three_hashes_and_signatureset':
                for name in ('2of3_ab','2of3_ac'):add(sec+'#'+name)
                for item in x['negative_signaturesets']:expect_row('negative_signaturesets#'+item['id'],item)
            elif sec=='device_signature_algorithms':
                for name in sorted(set(x)-{'rule'}):add(sec+'#'+name)
            elif sec in ('clause_commitment','claim_obj_golden'):add(sec+'#0')
            elif sec=='journal_commit_vectors':
                add(sec+'#init')
                for item in x['steps']:add(sec+'#'+item['id'])
            elif sec=='artifact_and_log_primitives':
                for sub,items in x.items():
                    key=sec+'.'+sub+'#'
                    if sub=='rules':continue
                    if sub=='log_entry_digests':
                        for name in sorted(items):
                            if name.startswith('entry_'):add(key+name)
                    elif isinstance(items,list):
                        for i,item in enumerate(items):
                            if sub=='x25519_low_order_rejects':add(key+str(i),'REFUSE','WIRE_KEY')
                            else:add(key+item['id'])
                    elif sub in ('auxpow_parent_is_auxpow_reject','ed25519_mixed_order_R_reject'):
                        add(key+'0','REFUSE',{'auxpow_parent_is_auxpow_reject':'TICKET_PROOF_INVALID','ed25519_mixed_order_R_reject':'WIRE_SIGNATURE'}[sub])
                    else:add(key+'0')
    if suite.startswith(('constraints-','ledger-','wire-')):local.sort(key=lambda r:r['id'].split('#')[0])
    rows.extend(local)
transcript=b''.join((json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'))+'\n').encode() for x in rows)
(out/'expected.ndjson').write_bytes(transcript)
print(json.dumps(dict(**digests, row_sha256=sha(transcript), rows=len(rows), bytes=len(transcript), by_suite=Counter(r['suite'] for r in rows), mini_golden=mini,runner_heading=heading),indent=2))
