#!/usr/bin/env python3
"""Slice C (draft.23, adapted from the draft.22 slice C script): inventory of stateful catch-up fields across the 5 sites in vectors/security-conformance.json
(+ refusal-coverage-matrix.json), parsed once.  Prints per-site/per-field counts and the case ids.
Sites (SPEC-05:195): LogCtx, PredecessorTerminalCheckpoint, NotarizationTicketEntry, AbsentNotaryProof,
ArtifactTicket release_*; plus top-level log_checkpoint runner inputs.
"""
import collections, json, sys
FIELDS = ['head_inclusion_proof', 'head_consistency_proof', 'reorg_prev_checkpoint', 'reorg_prev_checkpoint_txid',
          'reorg_prev_checkpoints_proof', 'reorg_prev_consistency_proof']

def scan(case, hits):
    inp = case.get('inputs', {})
    cid = case['id']
    def rec(o, path, site):
        if isinstance(o, dict):
            for k, v in o.items():
                kk = k[len('release_'):] if k.startswith('release_') else k
                if kk in FIELDS:
                    s = site
                    if k.startswith('release_') and site == 'ArtifactTicket':
                        s = 'ArtifactTicket.release_*'
                    hits[(s, kk)].append((cid, path + '.' + k, case.get('expected_verdict'), case.get('expected_refusal')))
                if k == 'log_ctx':
                    rec(v, path + '.log_ctx', 'LogCtx')
                elif k in ('predecessor_chain', 'release_predecessor_chain'):
                    for i, h in enumerate(v if isinstance(v, list) else []):
                        rec(h, path + '.%s[%d]' % (k, i), 'PredecessorTerminalCheckpoint')
                elif k == 'notarizations':
                    for i, h in enumerate(v if isinstance(v, list) else []):
                        rec(h, path + '.notarizations[%d]' % i, 'NotarizationTicketEntry')
                elif k == 'absent_notary_proofs':
                    for i, h in enumerate(v if isinstance(v, list) else []):
                        rec(h, path + '.absent_notary_proofs[%d]' % i, 'AbsentNotaryProof')
                elif k in ('ticket', 'post_fraud_ticket'):
                    rec(v, path + '.' + k, 'ArtifactTicket')
                elif k == 'steps':
                    for i, h in enumerate(v if isinstance(v, list) else []):
                        rec(h, path + '.steps[%d]' % i, 'step:' + str(h.get('kind') if isinstance(h, dict) else '?'))
                elif isinstance(v, (dict, list)) and k not in ('chain', 'checkpoint', 'head_checkpoint', 'reorg_prev_checkpoint', 'journal'):
                    rec(v, path + '.' + k, site)
        elif isinstance(o, list):
            for i, x in enumerate(o):
                rec(x, path + '[%d]' % i, site)
    rec(inp, 'inputs', 'top:' + case.get('runner', '?'))

def main():
    hits = collections.defaultdict(list)
    sec = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    for c in sec['cases']:
        scan(c, hits)
    mat = json.load(open('vectors/refusal-coverage-matrix.json', encoding='utf-8'))
    mcases = mat.get('cases') or mat.get('rows') or []
    for c in mcases:
        if isinstance(c, dict):
            c = dict(c)
            c.setdefault('id', 'matrix:' + str(c.get('code')))
            c.setdefault('expected_verdict', 'REFUSE')
            scan(c, hits)
    sites = sorted(set(s for s, _ in hits))
    print('%-34s' % 'site' + ''.join('%-14s' % f.replace('reorg_prev_', 'rp_').replace('_proof', '')[:13] for f in FIELDS))
    for s in sites:
        print('%-34s' % s + ''.join('%-14d' % len(hits[(s, f)]) for f in FIELDS))
    print()
    for (s, f), lst in sorted(hits.items()):
        if 'consistency' in f or s in ('LogCtx', 'PredecessorTerminalCheckpoint', 'NotarizationTicketEntry', 'AbsentNotaryProof', 'ArtifactTicket.release_*'):
            for cid, path, v, r in lst:
                print('%-30s %-26s %-75s %s %s' % (s, f, cid, v, r or ''))
    json.dump({'%s|%s' % k: v for k, v in hits.items()}, open(sys.argv[1] if len(sys.argv) > 1 else '/tmp/claude-1001/s/276296953222/scratchpad/c-slice/catchup_hits.json', 'w'), indent=0)

if __name__ == '__main__':
    main()
