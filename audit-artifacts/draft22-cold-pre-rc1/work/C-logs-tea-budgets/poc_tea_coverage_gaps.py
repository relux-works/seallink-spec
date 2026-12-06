#!/usr/bin/env python3
"""PoC C-07: the TrustedEpochAnchor MUSTs outside the log_checkpoint runner have no vectors.

(i)  PROFILE-artifact-v1:39 "Whenever the TrustedNotaryPin entry configures a policy-only trusted_epoch_anchor, the
     Gatekeeper MUST bind that trusted_epoch_anchor to the pinned notary's log_id lineage (...) and pass
     trusted_epoch_anchor into verify_log_checkpoint (TICKET_PROOF_INVALID on mismatch, D21-FIX-26)" and
     CONFORMANCE.md:33 ("Gatekeeper ActorRegistrationPin roots (binding absent-notary TEA check to log_id)"):
     how many artifact_ticket vectors configure a GatekeeperPolicy trusted_epoch_anchor?
(ii) D22-FIX-04 ancestor_log_ids (SPEC-05:155-:160, union into expected_log_id for verify_credential /
     verify_notary_act / verify_release / GatekeeperPolicy (:164) and into the log_seal freeze lineage): which runners
     exercise it?
(iii) SPEC-05:156 TEA ancestor invariants ([0]==root, [-1]==pred, log_id not in list, unique, dependentRequired):
     which have a negative vector?
RESULT: CONFIRMED iff (i) is 0, (ii) is a single runner, and >= 3 of the 5 invariants in (iii) have no negative.
"""
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl22 as C  # noqa: E402


def find(o, key):
    out = []
    if isinstance(o, dict):
        for k, v in o.items():
            if k == key:
                out.append(v)
            if k != 'chain':
                out += find(v, key)
    elif isinstance(o, list):
        for v in o:
            out += find(v, key)
    return out


def main():
    doc = C.load_json('vectors/security-conformance.json')
    mat = C.load_json('vectors/refusal-coverage-matrix.json')
    gk = []
    anc_by_runner = collections.Counter()
    inv = {'[0]!=root': [], '[-1]!=pred': [], 'log_id in list': [], 'duplicate ids': [], 'ancestors w/o predecessor': []}
    tickets = 0
    for c in doc['cases'] + [dict(m, id='matrix:' + m['code'], expected_verdict='REFUSE') for m in mat['cases']]:
        inp = c.get('inputs', {})
        if c.get('runner') == 'artifact_ticket':
            tickets += 1
            pol = inp.get('policy') or {}
            for e in (pol.get('trusted_notaries') or []) + (pol.get('trusted_release_issuers') or []):
                if isinstance(e, dict) and 'trusted_epoch_anchor' in e:
                    gk.append(c['id'])
        for t in find(inp, 'trusted_epoch_anchor'):
            if not isinstance(t, dict) or 'ancestor_log_ids' not in t:
                continue
            anc_by_runner[c.get('runner')] += 1
            a = t['ancestor_log_ids']
            if c.get('expected_verdict') != 'REFUSE' or not isinstance(a, list) or not a:
                continue
            if a[0] != t.get('root_log_id'):
                inv['[0]!=root'].append(c['id'])
            if a[-1] != t.get('predecessor_log_id'):
                inv['[-1]!=pred'].append(c['id'])
            if t.get('log_id') in a:
                inv['log_id in list'].append(c['id'])
            if len(set(a)) != len(a):
                inv['duplicate ids'].append(c['id'])
            if 'predecessor_log_id' not in t:
                inv['ancestors w/o predecessor'].append(c['id'])
    print('(i) artifact_ticket vectors: %d; with GatekeeperPolicy trusted_epoch_anchor: %d %s' % (tickets, len(gk), gk))
    print('(ii) TEA.ancestor_log_ids usage by runner:', dict(anc_by_runner))
    print('(iii) negative vectors per ancestor invariant:', {k: v for k, v in inv.items()})
    untested = [k for k, v in inv.items() if not v]
    ok = not gk and len(anc_by_runner) == 1 and len(untested) >= 3
    print(('RESULT: CONFIRMED -- 0/%d tickets configure a Gatekeeper TEA, ancestor_log_ids is exercised only by %s, '
           'and %d/5 ancestor invariants have no negative vector (%s)' % (tickets, list(anc_by_runner), len(untested),
                                                                         ', '.join(untested))) if ok else
          'RESULT: NOT-CONFIRMED')
    return 0 if ok else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print('RESULT: NOT-CONFIRMED -- error %r' % (e,))
        sys.exit(2)
