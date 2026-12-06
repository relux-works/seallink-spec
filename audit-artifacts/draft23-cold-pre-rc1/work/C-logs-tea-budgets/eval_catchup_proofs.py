#!/usr/bin/env python3
"""Slice C (draft.23, adapted from the draft.22 slice C script): evaluate EVERY embedded stateful catch-up proof (head_consistency_proof, reorg_prev_consistency_proof,
head_inclusion_proof) at all 5 sites + top-level log_checkpoint inputs + multi_step steps, with the clean-room
RFC 9162 verifier (SPEC-05:195 rules (i)-(v)), against the persisted prev_head of the same log.

For each proof: declared sizes vs. text-bound sizes (SPEC-05:194/196/197: first = prev_head.max_seq - 1,
second = cp.seq - 1; inclusion of C(prev_head.max_seq, csid) at leaf max_seq-1 in a tree of cp.seq-1 leaves),
cryptographic validity under the DECLARED sizes (what an unbound verifier checks) and under the BOUND sizes.
A negative vector discriminates the size binding only if its proof is crypto-valid under the declared sizes but the
declared sizes differ from the bound sizes.
Output: one line per proof + per-site summary.  Parses security-conformance.json once.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl23 as C  # noqa: E402


def B(h):
    return bytes.fromhex(h)


def heads_from_journal(j):
    out = {}
    if not isinstance(j, dict):
        return out
    for lid, h in (j.get('log_heads') or {}).items():
        if isinstance(h, dict):
            out[lid] = h
    for e in j.get('initial_entries') or []:
        if isinstance(e, dict) and e.get('kind') == 'log-head':
            b = e.get('body', {})
            out[b.get('log_id')] = b
    return out


def root_of(ph):
    if ph.get('checkpoints_root'):
        return B(ph['checkpoints_root'])
    if ph.get('checkpoints_peaks') is not None:
        return C.fold_right([B(x) for x in ph['checkpoints_peaks']])
    return None


def eval_cons(ph, cp, prf):
    first_b, second_b = ph['max_seq'] - 1, cp['seq'] - 1
    r1, r2 = root_of(ph), B(cp['checkpoints_root'])
    hs = [B(h) for h in prf['hashes']]
    declared_ok = r1 is not None and C.verify_consistency_spec(prf['first'], prf['second'], r1, r2, hs)
    bound_ok = r1 is not None and C.verify_consistency_spec(first_b, second_b, r1, r2, hs)
    return {'declared': (prf['first'], prf['second']), 'bound': (first_b, second_b),
            'sizes_match': (prf['first'], prf['second']) == (first_b, second_b),
            'crypto_ok_declared': declared_ok, 'crypto_ok_bound': bound_ok}


def eval_incl(ph, cp, prf):
    leaf = C.ckpt_leaf(ph['max_seq'] - 1, B(ph['checkpoint_state_id']))
    lb, tb = ph['max_seq'] - 1, cp['seq'] - 1
    hs = [B(h) for h in prf['hashes']]
    r = B(cp['checkpoints_root'])
    return {'declared': (prf['leaf_index'], prf['tree_size']), 'bound': (lb, tb),
            'sizes_match': (prf['leaf_index'], prf['tree_size']) == (lb, tb),
            'crypto_ok_declared': C.verify_inclusion(prf['leaf_index'], prf['tree_size'], leaf, hs, r),
            'crypto_ok_bound': C.verify_inclusion(lb, tb, leaf, hs, r)}


def _pl(cp):
    if isinstance(cp, dict) and isinstance(cp.get('payload'), dict) and all(
            k in cp['payload'] for k in ('log_id', 'seq', 'checkpoints_root')):
        return cp['payload']
    return None


def sites_of(case):
    for site, cont, cp, pre in _sites_of(case):
        if isinstance(cont, dict) and cp is not None:
            yield site, cont, cp, pre


def _sites_of(case):
    """Yield (site, container-dict, head-checkpoint-payload, prefix) for every catch-up carrying container."""
    inp = case['inputs']
    r = case['runner']
    if r == 'log_checkpoint':
        yield 'top:log_checkpoint', inp, _pl(inp.get('checkpoint')), ''
        for i, h in enumerate(inp.get('predecessor_chain') if isinstance(inp.get('predecessor_chain'), list) else []):
            yield 'PredecessorTerminalCheckpoint', h, _pl(h.get('checkpoint') if isinstance(h, dict) else None), ''
    if r == 'multi_step_journal':
        for i, s in enumerate(inp.get('steps') or []):
            if s.get('kind') == 'log_checkpoint':
                yield 'step:log_checkpoint', s, _pl(s.get('checkpoint')), ''
    lc = inp.get('log_ctx')
    if isinstance(lc, dict):
        hc = lc.get('head_checkpoint') or lc.get('checkpoint')
        if hc:
            yield 'LogCtx', lc, _pl(hc), ''
        for h in lc.get('predecessor_chain') or []:
            yield 'PredecessorTerminalCheckpoint', h, _pl(h.get('checkpoint') if isinstance(h, dict) else None), ''
    t = inp.get('ticket')
    if isinstance(t, dict):
        for e in t.get('notarizations') or []:
            hc = e.get('head_checkpoint') or e.get('checkpoint')
            if hc:
                yield 'NotarizationTicketEntry', e, _pl(hc), ''
            for h in e.get('predecessor_chain') or []:
                yield 'PredecessorTerminalCheckpoint', h, _pl(h.get('checkpoint') if isinstance(h, dict) else None), ''
        for e in t.get('absent_notary_proofs') or []:
            yield 'AbsentNotaryProof', e, _pl(e.get('head_checkpoint')), ''
            for h in e.get('predecessor_chain') or []:
                yield 'PredecessorTerminalCheckpoint', h, _pl(h.get('checkpoint') if isinstance(h, dict) else None), ''
        hc = t.get('release_head_checkpoint') or t.get('release_checkpoint')
        if hc:
            yield 'ArtifactTicket.release_*', t, _pl(hc), 'release_'
        for h in t.get('release_predecessor_chain') or []:
            yield 'PredecessorTerminalCheckpoint', h, _pl(h.get('checkpoint') if isinstance(h, dict) else None), ''


def main():
    doc = C.load_json('vectors/security-conformance.json')
    rows = []
    for c in doc['cases']:
        inp = c.get('inputs', {})
        heads = heads_from_journal(inp.get('journal'))
        for site, cont, cp, pre in sites_of(c):
            ph = heads.get(cp['log_id'])
            for kind in ('head_consistency_proof', 'reorg_prev_consistency_proof', 'head_inclusion_proof'):
                prf = cont.get(pre + kind)
                if prf is None:
                    continue
                if ph is None:
                    rows.append((c['id'], site, kind, c['expected_verdict'], c.get('expected_refusal'), None))
                    continue
                ev = eval_incl(ph, cp, prf) if kind == 'head_inclusion_proof' else eval_cons(ph, cp, prf)
                rows.append((c['id'], site, kind, c['expected_verdict'], c.get('expected_refusal'), ev))
    disc = []
    for cid, site, kind, v, code, ev in rows:
        if ev is None:
            print('%-64s %-30s %-28s %-6s NO-PREV-HEAD' % (cid[:64], site, kind, v))
            continue
        tag = ''
        if ev['crypto_ok_declared'] and not ev['sizes_match']:
            tag = '<== binding-discriminating'
            if v == 'REFUSE':
                disc.append((cid, site, kind))
        print('%-64s %-30s %-28s %-6s %-20s decl=%-9s bound=%-9s ok_decl=%-5s ok_bound=%-5s %s' % (
            cid[:64], site, kind, v, code or '', ev['declared'], ev['bound'], ev['crypto_ok_declared'],
            ev['crypto_ok_bound'], tag))
    n_neg = sum(1 for r in rows if r[3] == 'REFUSE' and r[5] is not None)
    n_neg_crypto = sum(1 for r in rows if r[3] == 'REFUSE' and r[5] is not None and not r[5]['crypto_ok_declared'])
    print('SUMMARY: %d proofs evaluated; %d inside REFUSE vectors (%d fail cryptographically under their own declared '
          'sizes); binding-discriminating REFUSE proofs: %d %s' % (len(rows), n_neg, n_neg_crypto, len(disc), disc))
    adm_bad = [r[0] for r in rows if r[3] == 'ADMIT' and r[5] is not None and not r[5]['crypto_ok_bound']]
    print('ADMIT vectors whose proof fails under the bound sizes (would contradict text):', adm_bad)
    return 0


if __name__ == '__main__':
    sys.exit(main())
