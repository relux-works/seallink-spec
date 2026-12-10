#!/usr/bin/env python3
"""A-04 PoC (clean-room; vectors + normative text only; no tools/ import).

Claim: five rules that D24-FIX-12 adds or claims to vector-pin have no vector that a draft.23-rule implementation would
fail (each new vector also violates a pre-existing rule with the same code, or never reaches the new rule):
 (a) F-42 12b: PROFILE-mail:86 'unconditionally enforce arguments.folder == actual_message_meta.folder' -- every
     folder-mismatch vector also fails the grant's folder predicate against the actual folder (draft.23 rule);
 (b) F-42 / registry constraints.json:75: agent/session op=checkpoint now reserves 1 'starts' -- the only checkpoint
     vector refuses QUOTA_EXCEEDED through the seallink/duration formula (missing max_wall_sec / exhausted), which gives
     the same row under the draft.23 and draft.24 formulas; the removed positive (GONE d7-b08 checkpoint 0-debit) has no
     negative replacement;
 (c) M-10: no admitted op=close with exp - now > 3600 (the '+3600 exemption' vector has exp = now + 300), and the
     extend '+3601' vector also drops a previously declared session quota (SPEC-06:188 non-widening, same SESSION_INVALID);
 (d) M-11: the blocks:10 rollover vector anchors at not_before_height 750010 = 0 mod 10, so grant-anchored buckets
     (SPEC-06:72) and epoch-aligned buckets coincide on every step;
 (e) M-7: the assent / contract_assents zero-write vectors' only spent seal is contract.seal, which verify_assent /
     verify_contract_assents never evaluate (SPEC-05:42 per-assent steps (1)-(7)), so their zero-closure assertions
     cannot fail.
"""
import json, subprocess, sys

def main():
    d = json.load(open('vectors/security-conformance.json'))
    by = {c['id']: c for c in d['cases']}
    res = {}
    # (a) mail/read folder
    def pred_ok(pred, v):
        if not pred: return True
        for op, arg in pred.items():
            if op == 'eq' and v != arg: return False
            if op == 'in' and v not in arg: return False
            if op == 'not_in' and v in arg: return False
            if op == 'prefix' and not str(v).startswith(arg): return False
        return True
    mism, disc = 0, 0
    for c in d['cases']:
        cand = []
        i = c['inputs']
        if c['runner'] in ('invocation', 'two_phase_commit', 'commit_edge') and i.get('invocation'):
            cand.append((i['invocation'], i.get('actual_message_meta'), i.get('bundle')))
        for s in i.get('steps') or []:
            if isinstance(s, dict) and s.get('invocation'):
                cand.append((s['invocation'], s.get('actual_message_meta'), s.get('bundle')))
            if isinstance(s, dict) and s.get('kind') == 'bearer_session' and s.get('action') == 'mail/read':
                cand.append(({'payload': {'action': 'mail/read', 'arguments': s.get('arguments'), 'target': s.get('target')}}, s.get('actual_message_meta'), {'grants': [s.get('grant_env')]}))
        for inv, meta, bundle in cand:
            p = inv.get('payload', inv)
            if p.get('action') != 'mail/read' or not isinstance(meta, dict) or 'folder' not in meta: continue
            af, mf = (p.get('arguments') or {}).get('folder'), meta['folder']
            if af == mf: continue
            mism += 1
            gs = (bundle or {}).get('grants') or []
            preds = [(cp.get('where') or {}).get('folder') for g in (gs if isinstance(gs, list) else gs.values()) if isinstance(g, dict)
                     for cp in g.get('payload', g).get('capabilities', []) if cp.get('action') == 'mail/read' and cp.get('target') == p.get('target')]
            if any(pred_ok(pr, af) and pred_ok(pr, mf) for pr in preds): disc += 1
    res['a'] = (mism >= 1 and disc == 0, f'folder-mismatch points={mism}, discriminating={disc}')
    # (b) checkpoint metering
    cps = []
    for c in d['cases']:
        i = c['inputs']
        cands = [(i.get('invocation'), i.get('bundle'), (c['expected_verdict'], c['expected_refusal']))] if c['runner'] == 'invocation' else []
        cands += [(s.get('invocation'), s.get('bundle'), (s.get('want_verdict'), s.get('want_refusal'))) for s in i.get('steps') or [] if isinstance(s, dict) and s.get('invocation')]
        for inv, b, want in cands:
            p = (inv or {}).get('payload', {})
            if p.get('action') == 'agent/session' and (p.get('arguments') or {}).get('op') == 'checkpoint':
                cps.append((c['id'], p['arguments'], want))
    reg24 = json.load(open('registry/constraints.json'))
    reg23 = json.loads(subprocess.run(['git', 'show', '945e99c:registry/constraints.json'], capture_output=True, check=True).stdout)
    f24 = {q['kind']: q['reserve_formula'] for q in reg24['standard_quota_kinds']}
    f23 = {q['kind']: q['reserve_formula'] for q in reg23['standard_quota_kinds']}
    case12a = by['d24-fix12-f42-12a-m11-session-halt-and-checkpoint-metered']
    st = case12a['inputs']['steps']
    cap = st[2]['bundle']['grants'][0]['payload']['capabilities'][0] if isinstance(st[2]['bundle']['grants'], list) else list(st[2]['bundle']['grants'].values())[0]['payload']['capabilities'][0]
    qmax = {(q['kind'], q['unit']): int(q['max']) for q in cap['quotas']}
    def simulate(version):
        used = {k: 0 for k in qmax}; out = []
        for s in st:
            a = s['invocation']['payload']['arguments']; op = a.get('op')
            res_ = {}
            refuse = False
            for (kind, unit), mx in qmax.items():
                if kind == 'seallink/count':
                    r = 0 if (unit == 'starts' and (op == 'halt' if version == 24 else op in ('checkpoint', 'halt'))) else 1
                elif kind == 'seallink/duration':
                    if version in (24, 'mutant') and op == 'halt': r = 0
                    else:
                        v = a.get('max_duration_sec') or a.get('max_wall_sec')
                        if v is None: refuse = True; r = None
                        else: r = int(v)
                if r is not None and used[(kind, unit)] + r > mx: refuse = True
                res_[(kind, unit)] = r
            if refuse: out.append('REFUSE/QUOTA_EXCEEDED')
            else:
                for k, r in res_.items(): used[k] += r
                out.append('ADMIT')
        return out
    s23, s24, smut = simulate(23), simulate(24), simulate('mutant')  # mutant = draft.24 minus the checkpoint-metering change
    want = [('ADMIT' if s.get('want_verdict') == 'ADMIT' else 'REFUSE/' + str(s.get('want_refusal'))) for s in st]
    print('(b) registry starts formula d23:', f23['seallink/count']); print('    registry starts formula d24:', f24['seallink/count'])
    print('    12a steps want:', want, '| draft.23 formulas:', s23, '| draft.24 formulas:', s24, '| draft.24 minus checkpoint metering:', smut)
    # step 2 under d24 WITHOUT the duration quota (i.e. only the starts-metering rule could refuse)
    used_starts_after_0_1 = 1 + 0
    starts_alone_refuses = used_starts_after_0_1 + 1 > qmax[('seallink/count', 'starts')]
    res['b'] = (len(cps) == 1 and s24 == want and smut == want and not starts_alone_refuses and 'd7-b08-agent-session-checkpoint-zero-debit-admit' not in by,
                f'checkpoint points in suite={len(cps)}; draft.24 rules with and without checkpoint metering give the same step rows; starts alone would refuse={starts_alone_refuses}; GONE positive not replaced by a negative')
    # (c) M-10 close/extend
    closes, ext = [], []
    for c in d['cases']:
        if c['runner'] != 'session_lifecycle': continue
        prev = None
        for s in c['inputs']['steps']:
            if s.get('kind') != 'session_open': continue
            p = s['session_open']['payload']; now = s['chain']['now']
            if p['op'] == 'close': closes.append((c['id'], p['exp'] - now, s.get('want_verdict')))
            if p['op'] == 'extend':
                nk = {(q['kind'], q['resource'], q['unit'], q['window']) for q in p.get('quotas', [])}
                ext.append((c['id'], p['exp'] - now, s.get('want_verdict'), s.get('want_refusal'), [k for k in (prev or set()) if k not in nk]))
            if p['op'] in ('open', 'extend'): prev = {(q['kind'], q['resource'], q['unit'], q['window']) for q in p.get('quotas', [])}
    long_close_admits = [x for x in closes if x[1] > 3600 and x[2] == 'ADMIT']
    plus3601 = [x for x in ext if x[1] > 3600]
    isolated = [x for x in plus3601 if not x[4]]
    print('(c) close steps (case, exp-now, want):', closes)
    print('    extend steps with exp-now > 3600 (case, exp-now, want, code, dropped prior quotas):', plus3601)
    res['c'] = (not long_close_admits and plus3601 and not isolated, f'admitted closes with exp-now>3600={len(long_close_admits)}; isolated extend-ceiling negatives={len(isolated)}')
    # (d) M-11 blocks bucket anchor
    m11 = by['d24-fix12-m11-blocks-window-bucket-rollover-admit']
    same = True; rows = []
    for s in m11['inputs']['steps']:
        g = s['bundle']['grants']; gp = (g[0] if isinstance(g, list) else list(g.values())[0])['payload']
        q = gp['capabilities'][0]['quotas'][0]; N = int(q['window'].split(':')[1]); a = gp['not_before_height']; t = s['chain']['tip_height']
        b_grant = a + ((t - a) // N) * N; b_epoch = (t // N) * N
        rows.append((t, b_grant, b_epoch)); same &= (b_grant == b_epoch)
    blocks_cases = 0
    for c in d['cases']:
        txt = json.dumps(c['inputs'])
        if '"window": "blocks:' in txt and c['runner'] in ('invocation', 'multi_step_journal', 'session_lifecycle', 'bearer_session', 'two_phase_commit', 'commit_edge', 'sibling_rows_replay'):
            blocks_cases += 1
    print('(d) m11 (tip, grant-anchored bucket, epoch-aligned bucket):', rows)
    res['d'] = (same, f'grant-anchored == epoch-aligned on all {len(rows)} steps')
    # (e) M-7 assent / contract_assents: spent outpoints referenced by the inputs
    spec05_42 = open('spec/SPEC-05-contracts-and-credentials.md', encoding='utf-8').read().splitlines()[41]
    seal_step = ('contract.seal' in spec05_42) or ('contract seal' in spec05_42.lower())
    vac = []
    for cid in ('d24-fix12-m7-preauth-zero-write-assent-refuse', 'd24-fix12-m7-preauth-zero-write-contract-assents-refuse'):
        i = by[cid]['inputs']
        spent = {(t, o) for t, tx in i['chain']['txs'].items() for o, v in (tx.get('outputs') or {}).items() if v.get('spent_by_txid')}
        ct = i['contract'].get('payload', i['contract'])
        seal = (ct['seal']['txid'], str(ct['seal']['vout']))
        vac.append((cid, seal in spent))
    print('(e) SPEC-05:42 per-assent order mentions a contract-seal evaluation:', seal_step, '| contract.seal spent in fixture:', vac)
    res['e'] = (not seal_step and all(v for _, v in vac), 'contract.seal is the spent seal; no verify_assent/contract_assents step evaluates it')
    for k in sorted(res): print(f'  ({k})', 'HOLDS' if res[k][0] else 'does-not-hold', '-', res[k][1])
    ok = all(v[0] for v in res.values())
    print('RESULT:', 'CONFIRMED' if ok else 'NOT-CONFIRMED',
          '- 5 D24-FIX-12 rules (12b folder, checkpoint metering, M-10 close exemption/extend ceiling, M-11 bucket anchor, M-7 assent zero-write) have no discriminating vector'
          if ok else '- at least one sub-claim does not hold: ' + ','.join(k for k, v in res.items() if not v[0]))
    return 0 if ok else 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # noqa
        import traceback; traceback.print_exc()
        print('RESULT: NOT-CONFIRMED - error:', repr(e)); sys.exit(2)
