#!/usr/bin/env python3
"""PoC (LOW, editorial/hygiene) in the slice-C domain, draft.23:
 (i)  SPEC-05:226 (new D23-FIX-03 text) names reference-implementation internals `_verify_rebound_pin` and
      `ignore_role_break = true` as the normative definition of the check; neither identifier is defined anywhere else in
      the 41-file corpus, so a clean-room reader must infer the scope of "issuer rebound/origin pin verification".
 (ii) ADMIT vector d20-dec2-tea-nonterminal-handover-l1-to-l2-admit carries a `log_id` member inside predecessor_chain[0],
      which the closed normative type log.schema.json#/$defs/PredecessorTerminalCheckpoint (additionalProperties false;
      also the item type of LogCtx.predecessor_chain) forbids; only the runner-contract SecurityCase types
      log_checkpoint inputs.predecessor_chain items as bare objects. A verifier validating entries against the normative
      type refuses this ADMIT vector.
RESULT: CONFIRMED iff both hold."""
import glob, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import validator_for_target  # noqa: E402
corpus = sorted(glob.glob('spec/*.md')) + sorted(glob.glob('profiles/PROFILE-*.md')) + sorted(glob.glob('schemas/*.json')) + \
    sorted(glob.glob('registry/*.json')) + ['conformance/schemas/chainview.schema.json',
    'conformance/schemas/independent-verification.schema.json', 'CONFORMANCE.md', 'OPEN-QUESTIONS.md', 'vectors/RUNNERS.md']
hits = {}
for ident in ('_verify_rebound_pin', 'ignore_role_break'):
    for f in corpus:
        for i, l in enumerate(open(f, encoding='utf-8'), 1):
            if ident in l:
                hits.setdefault(ident, []).append('%s:%d' % (f, i))
print('(i) corpus files scanned: %d; occurrences: %s' % (len(corpus), hits))
i_ok = all(v == ['spec/SPEC-05-contracts-and-credentials.md:226'] for v in hits.values()) and len(hits) == 2
doc = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
c = next(x for x in doc['cases'] if x['id'] == 'd20-dec2-tea-nonterminal-handover-l1-to-l2-admit')
V = validator_for_target('schemas/log.schema.json#/$defs/PredecessorTerminalCheckpoint')
errs = [e.message for e in V.iter_errors(c['inputs']['predecessor_chain'][0])]
rc = json.load(open('schemas/runner-contract.schema.json'))
loose = any(json.dumps(v).find('"predecessor_chain": {"type": "array", "items": {"type": "object"}}') >= 0 for v in [rc])
print('(ii) %s expected %s; predecessor_chain[0] vs closed PredecessorTerminalCheckpoint: %s; runner-contract loose item '
      'typing present: %s' % (c['id'], c['expected_verdict'], errs, loose))
ii_ok = c['expected_verdict'] == 'ADMIT' and errs and loose
print('RESULT: %s' % ('CONFIRMED -- implementation identifiers define a normative check; an ADMIT vector relies on a member '
                      'the closed normative type forbids' if (i_ok and ii_ok) else 'NOT-CONFIRMED'))
sys.exit(0 if (i_ok and ii_ok) else 1)
