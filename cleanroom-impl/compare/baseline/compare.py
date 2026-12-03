#!/usr/bin/env python3
"""Compare frozen Go and Rust per-case NDJSON without invoking either verifier."""
import argparse
import collections
import hashlib
import json
import pathlib

WIRE = 'wire-jcs-and-hashes'
LEDGER = 'ledger-scripts-and-opreturn'
PROTOCOL = {'security-conformance', 'refusal-coverage-matrix'}
SUITES = (WIRE, LEDGER, 'constraints-and-schemas', 'refusal-coverage-matrix',
          'security-conformance', 'trace-01-mail-offline-revoke',
          'trace-02-guardian-succession-assent', 'trace-03-delegation-pool-single-use',
          'trace-04-agent-guardian-intake')
VERDICTS = {'ADMIT', 'ADMIT_WARD', 'ADMIT_AUTONOMOUS', 'UNCERTAIN', 'REFUSE'}
CHECKPOINT = {'empty_root', 'mth_3', 'mth_4', 'mth_5', 'peaks_3', 'inclusion_idx2_in_5'}

def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'))

def digest(data):
    return hashlib.sha256(data).hexdigest()

def load(path):
    data = path.read_bytes()
    rows = {}
    per_suite = collections.defaultdict(list)
    for line in data.splitlines(keepends=True):
        value = json.loads(line)
        key = (value['suite'], value['id'])
        if key in rows or value['suite'] not in SUITES:
            raise ValueError(f'duplicate or unknown suite case {key}')
        rows[key] = value
        per_suite[key[0]].append(line)
    if set(per_suite) != set(SUITES):
        raise ValueError(f'incomplete inventory {path}')
    return rows, {s: b''.join(v) for s,v in per_suite.items()}, data

def group_id(suite, case_id):
    # Aliases name the same indexed input or section on both implementations.
    if suite == WIRE:
        if case_id == 'journal_commit_vectors/c0':
            return 'c0'
        if case_id.startswith('x25519_low_order_rejects/'):
            return 'x25519-invalid-' + case_id.rsplit('/', 1)[1]
        if case_id in CHECKPOINT:
            return 'rfc9162_checkpoints_tree'
        for section in ('smt256_fixed_depth', 'smt256_multi_leaf'):
            if case_id.startswith(section + '/'):
                return section
    if suite == LEDGER and case_id.startswith('namecoin-retarget-'):
        return case_id.removeprefix('namecoin-')
    return case_id

def group(rows):
    result = collections.defaultdict(list)
    for (s, key), row in rows.items():
        result[(s,group_id(s,key))].append(row)
    return result

def projection(rows, side, suite, registered):
    if not rows:
        return {'kind':'missing'}
    if suite not in PROTOCOL:
        statuses = {r['status'] for r in rows}
        state = 'fail' if 'fail' in statuses else 'unimplemented' if 'unimplemented' in statuses else 'pass'
        if not statuses <= {'fail','pass','unimplemented'}:
            raise ValueError(f'unknown direct status {statuses}')
        return {'kind':'assertion','status':state}
    if len(rows) != 1:
        raise ValueError('security and matrix results require one row each')
    row = rows[0]
    if row['status'] == 'unimplemented':
        return {'kind':'unimplemented'}
    if side == 'go':
        verdict, code = row.get('actual_verdict'), row.get('actual_refusal')
    else:
        actual = row['actual']
        verdict, code = actual.get('verdict'), actual.get('refusal')
    if verdict == 'REFUSE' and code in registered:
        return {'kind':'protocol','verdict':verdict,'refusal':code}
    if verdict in VERDICTS - {'REFUSE'} and code is None:
        return {'kind':'protocol','verdict':verdict,'refusal':None}
    return {'kind':'harness_failure','value':verdict,'detail':code}

def compare(go, rust):
    if go['kind']=='missing' or rust['kind']=='missing':
        return 'missing_on_one_side'
    if go['kind']=='unimplemented' or rust['kind']=='unimplemented':
        return 'protocol_unimplemented'
    if go['kind']=='harness_failure' or rust['kind']=='harness_failure':
        return 'protocol_harness_failure'
    if go['kind']=='assertion' and rust['kind']=='assertion':
        if go['status']=='unimplemented' or rust['status']=='unimplemented':
            return 'assertion_unimplemented'
        return 'assertion_agreement' if go==rust else 'assertion_disagreement'
    if go['kind']=='protocol' and rust['kind']=='protocol':
        return 'protocol_agreement' if go==rust else 'protocol_disagreement'
    raise ValueError(f'incompatible records {go} {rust}')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('go','rust','registry','vectors','out'):
        p.add_argument('--'+key,type=pathlib.Path,required=True)
    for key in ('go-commit','rust-commit'):
        p.add_argument('--'+key,required=True)
    args=p.parse_args()
    gr,gs,gb=load(args.go)
    rr,rs,rb=load(args.rust)
    reg={r['code'] for r in json.loads(args.registry.read_bytes())['codes']}
    gg, rg = group(gr), group(rr)
    args.out.mkdir(parents=True,exist_ok=True)
    meta={'go_commit':args.go_commit,'rust_commit':args.rust_commit,
          'go_rows':len(gr),'rust_rows':len(rr),'go_sha256':digest(gb),'rust_sha256':digest(rb),
          'byte_identical':gb==rb,'suites':{},'counts':collections.Counter(),
          'canonical_equal_but_both_failed':0,'go_harness_failures':0,'rust_harness_failures':0,
          'go_statuses':dict(collections.Counter(row['status'] for row in gr.values())),
          'rust_statuses':dict(collections.Counter(row['status'] for row in rr.values()))}
    with (args.out/'aligned.ndjson').open('w',encoding='utf-8',newline='\n') as all_cases, (args.out/'divergences.ndjson').open('w',encoding='utf-8',newline='\n') as differences:
        for s in SUITES:
            row_counts=collections.Counter()
            identity_counts=collections.Counter()
            ids=sorted({i for suite,i in set(gg)|set(rg) if suite==s})
            fixture_bytes=(args.vectors/(s+'.json')).read_bytes()
            if s in PROTOCOL:
                cases=json.loads(fixture_bytes)['cases']
                normative={c.get('id',c.get('code')):c for c in cases}
                if len(normative)!=len(cases) or set(ids)!=set(normative):
                    raise ValueError(f'{s}: case IDs differ from published vectors')
                for case_id,case in normative.items():
                    expected=(case.get('expected_verdict','REFUSE'),case.get('expected_refusal'))
                    for side,reports in [('go',gg),('rust',rg)]:
                        records=reports.get((s,case_id),[])
                        for record in records:
                            encoded=((record['expected_verdict'],record.get('expected_refusal')) if side=='go'
                                     else (record['expected']['verdict'],record['expected'].get('refusal')))
                            if record['runner']!=case['runner'] or encoded!=expected:
                                raise ValueError(f'{s}/{case_id}: {side} published contract differs')
            projections={'go':[], 'rust':[]}
            for i in ids:
                a,b=gg[(s,i)],rg[(s,i)]
                go=projection(a,'go',s,reg)
                rust=projection(b,'rust',s,reg)
                cmp=compare(go,rust)
                ids_go=[r['id'] for r in a]
                ids_rust=[r['id'] for r in b]
                if not a or not b:
                    identity='one_sided'
                elif len(a)!=1 or len(b)!=1:
                    identity='grouped'
                elif ids_go != ids_rust:
                    identity='alias'
                else:
                    identity='exact'
                row_counts[cmp]+=1
                identity_counts[identity]+=1
                astatus=sorted({r['status'] for r in a})
                bstatus=sorted({r['status'] for r in b})
                flags=[]
                if cmp not in {'assertion_agreement','protocol_agreement'}:
                    flags.append(cmp)
                if astatus!=bstatus:
                    flags.append('fixture_status_difference')
                if identity!='exact':
                    flags.append('case_'+identity)
                if cmp=='protocol_agreement' and astatus==bstatus==['fail']:
                    meta['canonical_equal_but_both_failed']+=1
                    flags.append('both_miss_fixture')
                for side,projection_value in [('go',go),('rust',rust)]:
                    projections[side].append(canonical([s,i,projection_value]))
                    if projection_value['kind']=='harness_failure':
                        meta[side+'_harness_failures']+=1
                record={'suite':s,'id':i,'identity':identity,'comparison':cmp,'flags':flags,
                        'go':{'canonical':go,'rows':a},'rust':{'canonical':rust,'rows':b}}
                encoded=canonical(record)+'\n'
                all_cases.write(encoded)
                if flags:
                    differences.write(encoded)
            go_projection='\n'.join(projections['go'])+'\n'
            rust_projection='\n'.join(projections['rust'])+'\n'
            meta['suites'][s]={'go_rows':sum(1 for k in gr if k[0]==s),'rust_rows':sum(1 for k in rr if k[0]==s),
                               'fixture_sha256':digest(fixture_bytes),'joined_units':len(ids),'identity':identity_counts,'counts':row_counts,
                               'go_bytes_sha256':digest(gs[s]),'rust_bytes_sha256':digest(rs[s]),
                               'byte_identical':gs[s]==rs[s],'go_projection_sha256':digest(go_projection.encode()),
                               'rust_projection_sha256':digest(rust_projection.encode()),'projections_equal':go_projection==rust_projection}
            meta['counts'].update(row_counts)
    for key in ('aligned','divergences'):
        data=(args.out/(key+'.ndjson')).read_bytes()
        meta[key+'_rows']=len(data.splitlines())
        meta[key+'_sha256']=digest(data)
    (args.out/'summary.json').write_text(json.dumps(meta,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print(json.dumps({'counts':meta['counts'],'joined':meta['aligned_rows'],'flagged':meta['divergences_rows']}))

if __name__=='__main__':
    main()
