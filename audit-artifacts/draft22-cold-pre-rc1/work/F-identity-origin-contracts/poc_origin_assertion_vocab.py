#!/usr/bin/env python3
"""F-07 PoC (draft.21 E2-10 re-check): origin_status post-condition assertions use outcome strings that no normative
file defines, so a clean-room runner cannot evaluate them from the text.

schemas/runner-contract.schema.json pins expect_rebind_outcome to the enum
{promoted, cancelled_restored, rejected, aborted_b2_invalid, intercepted_by_0x0c, pending}; expect_recovery_outcome is a
free string; RUNNERS.md:219 only lists the key names.  SPEC-04 §6/§6.1 speak of "inert", "aborted_b2_invalid",
"aborted_rec_invalid", "promote", "cancel", "intercepts".  Counts how many vectors assert each value and how many values
occur nowhere in the spec/RUNNERS text.
"""
import json, os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, corpus_text, run, REPO


def main():
    rc = json.load(open(os.path.join(REPO, 'schemas', 'runner-contract.schema.json')))
    enum = None
    def walk(o):
        nonlocal enum
        if isinstance(o, dict):
            if 'expect_rebind_outcome' in o and isinstance(o['expect_rebind_outcome'], dict) and 'enum' in o['expect_rebind_outcome']:
                enum = o['expect_rebind_outcome']['enum']
            for v in o.values(): walk(v)
        elif isinstance(o, list):
            for v in o: walk(v)
    walk(rc)
    print('[1] runner-contract expect_rebind_outcome enum:', enum)
    corpus = corpus_text()
    prose = '\n'.join(t for f, t in corpus.items() if f.endswith('.md'))
    used = collections.Counter(); rec = collections.Counter()
    for c in iter_security_cases():
        i = c['inputs']
        if c['runner'] != 'origin_status':
            continue
        if 'expect_rebind_outcome' in i: used[i['expect_rebind_outcome']] += 1
        if 'expect_recovery_outcome' in i: rec[i['expect_recovery_outcome']] += 1
    print('[2] vectors asserting expect_rebind_outcome:', dict(used), '; expect_recovery_outcome:', dict(rec))
    undefined = {}
    for v in sorted(set(used) | set(rec)):
        n = prose.count('`' + v + '`')
        undefined[v] = n
    print('[3] backticked occurrences of each asserted value in spec/*.md + RUNNERS.md + CONFORMANCE.md + OPEN-QUESTIONS.md + profiles:', undefined)
    missing = [v for v, n in undefined.items() if n == 0]
    n_cases = sum(used[v] for v in missing if v in used) + sum(rec[v] for v in missing if v in rec)
    print('    undefined values: %s used by %d assertions' % (missing, n_cases))
    if missing:
        print('RESULT: CONFIRMED %d asserted outcome value(s) %s (used by %d origin_status assertions) are defined by no normative prose' % (len(missing), missing, n_cases))
        return 0
    print('RESULT: NOT-CONFIRMED all asserted values defined')
    return 1


if __name__ == '__main__':
    run(main)
