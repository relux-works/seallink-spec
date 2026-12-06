#!/usr/bin/env python3
"""PoC C-09 (LOW, editorial residuals in the log/TEA/RFC 9162 area; mechanical grep of the normative corpus).
  (a) schemas/log.schema.json Rfc9162ConsistencyProof.description still defers to "code": "first <= second enforced
      semantically in code" (draft.21 E1-F7a), while SPEC-05:195 now states rules (i)-(v).
  (b) PROFILE-artifact-v1:39 names a non-existent "TrustedNotaryPin" (no such $defs; trusted_notaries[] items are
      anonymous) (draft.21 E1-F7b).
  (c) SPEC-05:141 heartbeat "exempt ONLY for permanent EOL terminal == true without handover_next_policy" vs SPEC-05:176
      / :110 and PROFILE-artifact-v1:35, which also stop heartbeat enforcement for the 0x0b(log_seal) frozen head
      (draft.21 E1-F7c).
  (d) RUNNERS.md §5.1 lists rfc9162_consistency_proofs[] twice: as a top-level section (row id
      "rfc9162_consistency_proofs#<id>", matches the data and canonical NDJSON) and inside the artifact_and_log_primitives
      composite (would be "artifact_and_log_primitives.rfc9162_consistency_proofs#<id>"); the composite has no such key.
  (e) SPEC-05:155 calls an up-to-4096-entry ancestor_log_ids list "O(1) wire space".
RESULT: CONFIRMED iff all five residuals are present.
"""
import json
import sys


def main():
    sch = json.load(open('schemas/log.schema.json', encoding='utf-8'))
    a = 'enforced semantically in code' in sch['$defs']['Rfc9162ConsistencyProof']['description']
    prof = open('profiles/PROFILE-artifact-v1.md', encoding='utf-8').read().splitlines()
    pa = json.load(open('schemas/profile-artifact.schema.json', encoding='utf-8'))
    b = 'TrustedNotaryPin' in prof[38] and 'TrustedNotaryPin' not in pa['$defs']
    spec = open('spec/SPEC-05-contracts-and-credentials.md', encoding='utf-8').read().splitlines()
    c = ('exempt ONLY for permanent EOL `terminal == true` without `handover_next_policy`' in spec[140]
         and 'stopping `heartbeat_max_blocks` enforcement' in spec[175] and 'frozen head' in prof[34])
    run = open('vectors/RUNNERS.md', encoding='utf-8').read().splitlines()
    top = [i + 1 for i, l in enumerate(run) if l.startswith('- `rfc9162_consistency_proofs[]`')]
    comp = [i + 1 for i, l in enumerate(run) if l.startswith('  - `rfc9162_consistency_proofs[]`')]
    w = json.load(open('vectors/wire-jcs-and-hashes.json', encoding='utf-8'))
    d = bool(top) and bool(comp) and 'rfc9162_consistency_proofs' in w and \
        'rfc9162_consistency_proofs' not in w['artifact_and_log_primitives']
    e = 'in O(1) wire space' in spec[154] and sch['$defs']['TrustedEpochAnchor']['properties']['ancestor_log_ids']['maxItems'] == 4096
    print('(a) schema description "in code": %s\n(b) TrustedNotaryPin at PROFILE:39 without $defs: %s\n'
          '(c) SPEC-05:141 "exempt ONLY" vs :176/PROFILE:35 frozen-head exemption: %s\n'
          '(d) RUNNERS rfc9162_consistency_proofs[] listed at top level (line %s) AND in composite (line %s), data top-level only: %s\n'
          '(e) "O(1) wire space" for maxItems 4096 list: %s' % (a, b, c, top, comp, d, e))
    ok = a and b and c and d and e
    print('RESULT: CONFIRMED -- 5/5 editorial residuals present' if ok else 'RESULT: NOT-CONFIRMED -- some residuals fixed')
    return 0 if ok else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as ex:  # pragma: no cover
        print('RESULT: NOT-CONFIRMED -- error %r' % (ex,))
        sys.exit(2)
