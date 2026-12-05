#!/usr/bin/env python3
"""PoC E1-F5: SPEC-05:195 says stateful catch-up fields incl. head_consistency_proof /
reorg_prev_consistency_proof are 'propagated uniformly across ALL 5 head/handover sites (LogCtx,
PredecessorTerminalCheckpoint, NotarizationTicketEntry, AbsentNotaryProof, ArtifactTicket release_*)'.
Count where the corpus actually exercises them. Run from repo root."""
import json, sys, collections

FIELDS = ('head_consistency_proof', 'reorg_prev_consistency_proof', 'head_inclusion_proof', 'reorg_prev_checkpoint',
          'release_head_consistency_proof', 'release_reorg_prev_consistency_proof', 'release_head_inclusion_proof',
          'release_reorg_prev_checkpoint')

def site_of(path, runner):
    if '/predecessor_chain/' in path or '/release_predecessor_chain/' in path or path.startswith('/predecessor_terminal_checkpoint'):
        return 'PredecessorTerminalCheckpoint'
    if '/absent_notary_proofs/' in path: return 'AbsentNotaryProof'
    if '/notarizations/' in path: return 'NotarizationTicketEntry'
    if '/release_' in path and runner == 'artifact_ticket': return 'ArtifactTicket.release_*'
    if 'log_ctx' in path: return 'LogCtx(%s)' % runner
    if runner == 'log_checkpoint' and path.count('/') == 1: return 'log_checkpoint top-level inputs'
    return 'other:' + path

def walk(o, path=''):
    if isinstance(o, dict):
        for k, v in o.items():
            yield path + '/' + k, k, v
            yield from walk(v, path + '/' + k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from walk(v, path + '/%d' % i)

def main():
    cnt = collections.Counter()
    for suite in ('vectors/security-conformance.json', 'vectors/refusal-coverage-matrix.json'):
        d = json.load(open(suite, encoding='utf-8'))
        for c in d['cases']:
            r = c.get('runner')
            for p, k, v in walk(c.get('inputs', {})):
                if k in FIELDS:
                    cnt[(k.replace('release_', ''), site_of(p, r))] += 1
    sites = ['log_checkpoint top-level inputs', 'LogCtx(credential)', 'LogCtx(notary_act)', 'LogCtx(release)',
             'PredecessorTerminalCheckpoint', 'NotarizationTicketEntry', 'AbsentNotaryProof', 'ArtifactTicket.release_*']
    print('%-34s %10s %10s %10s %10s' % ('site', 'head_cons', 'reorg_cons', 'head_incl', 'reorg_prev'))
    zero_cons = []
    for s in sites:
        row = [cnt[('head_consistency_proof', s)], cnt[('reorg_prev_consistency_proof', s)], cnt[('head_inclusion_proof', s)], cnt[('reorg_prev_checkpoint', s)]]
        print('%-34s %10d %10d %10d %10d' % (s, *row))
        if s != 'log_checkpoint top-level inputs' and row[0] + row[1] == 0:
            zero_cons.append(s)
    others = {k: v for k, v in cnt.items() if k[1] not in sites}
    if others: print('other paths:', others)
    if len(zero_cons) == len(sites) - 1:
        print('RESULT: CONFIRMED')
        print('reason: RFC 9162 consistency proofs are exercised only as top-level log_checkpoint inputs; 0 vectors at LogCtx, PredecessorTerminalCheckpoint, NotarizationTicketEntry, AbsentNotaryProof, ArtifactTicket release_*')
        sys.exit(0)
    print('RESULT: NOT-CONFIRMED')
    print('reason: consistency proofs exercised at', [s for s in sites if s not in zero_cons])
    sys.exit(1)

if __name__ == '__main__':
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        print('RESULT: ERROR', repr(e)); sys.exit(2)
