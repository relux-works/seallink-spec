#!/usr/bin/env python3
"""Slice C (draft.23) task 1/4: derive every COLD log_checkpoint vector that carries a TrustedEpochAnchor, a
predecessor_chain, or a D23-FIX-07b log_seal fixture, from the draft.23 SPEC-05 text only (tea23.py), and compare with
the expected vector outcome. Warm (persisted log-head) cases are out of scope of this derivation.
Usage (repo root): <venv-python> -P -s .../derive_tea_cases_d23.py [--root-reading gso_tx|root_cp1] [--ids-only PREFIX]
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tea23 as T  # noqa: E402

SUB = '/tmp/claude-1001/s/276296953222/scratchpad/c-slice/log_cases.json'


def select(cases):
    for c in cases:
        if c['runner'] != 'log_checkpoint':
            continue
        inp = c['inputs']
        if T.is_warm(inp):
            continue
        if 'trusted_epoch_anchor' in inp or inp.get('predecessor_chain') or c['id'].startswith('d23-fix07b'):
            yield c


def main():
    rr = 'gso_tx'
    if '--root-reading' in sys.argv:
        rr = sys.argv[sys.argv.index('--root-reading') + 1]
    pref = None
    if '--ids-only' in sys.argv:
        pref = sys.argv[sys.argv.index('--ids-only') + 1]
    src = SUB if os.path.exists(SUB) else 'vectors/security-conformance.json'
    doc = json.load(open(src, encoding='utf-8'))
    cases = doc.get('selected') or doc['cases']
    rows = []
    for c in select(cases):
        if pref and not c['id'].startswith(pref):
            continue
        got, code, why = T.run_case(c, root_reading=rr)
        ok = got == c['expected_verdict'] and (got != 'REFUSE' or code == c.get('expected_refusal'))
        rows.append((ok, c['id'], c['expected_verdict'], c.get('expected_refusal') or '', got, code, why))
    for ok, cid, ev, ec, got, code, why in rows:
        print('%-4s %-66s exp=%-6s %-20s got=%-6s %-20s %s' % ('OK' if ok else 'DIFF', cid[:66], ev, ec, got, code, why[:120]))
    n_tea = sum(1 for r in rows if True)
    print('SUMMARY(root_reading=%s): %d/%d cold TEA/predecessor/07b log_checkpoint vectors derived from draft.23 text match'
          % (rr, sum(r[0] for r in rows), n_tea))
    return 0 if all(r[0] for r in rows) else 1


if __name__ == '__main__':
    sys.exit(main())
