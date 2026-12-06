#!/usr/bin/env python3
"""Slice C (draft.23) prior M-6 regression: re-measure the two numeric examples draft.23 now states, using the draft.22
slice C builders (schema-valid instances, Restricted-JCS byte counts, registry max_bytes):
  SPEC-05:206 / PROFILE-artifact:23: 'an illustrative 24-notary zero-hop ticket measures ~605 KB', 'a single 64-hop
  32-of-32 P2WPKH lineage measures ~841 KB', '32 maximal notaries or dual 64-hop release+notary lineages exceed 1 MiB'.
Prints sizes for a grid of notary role-policy sizes (1/16/32 keys) and proof sizes; no PASS/FAIL - measurement only.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wire_builders_d22 as W  # noqa: E402
from wirelib import Prof, schema_errors, size  # noqa: E402

CAP = W.CAP_T
rows = []


def meas(label, obj, typ):
    errs = schema_errors(obj, typ)
    n = size(obj)
    rows.append({'label': label, 'bytes': n, 'fits': n <= CAP, 'schema_errors': len(errs)})
    print('%-78s %9d B  %-5s schema_errors=%d' % (label, n, 'fits' if n <= CAP else 'OVER', len(errs)))


for role_n in (1, 16, 32):
    for sib, sep, lbl in ((16, False, 'SMT16, act in current head'), (32, True, 'SMT32, separate head'),
                          (256, True, 'SMT256, separate head')):
        p = Prof(name_len=11, owner='key', role_n=role_n, seal='key', smt_siblings=sib)
        t = W.ticket(p, [W.notarization(p, 'n%02d' % i, 0, 1, separate_head=sep) for i in range(24)])
        meas('ticket: 24 notaries, 0 hops, %2d-key role policy, %s' % (role_n, lbl), t, 'seallink-ticket/1')
TYP = Prof(name_len=11, owner='key', role_n=32, seal='key', smt_siblings=32)
meas('ticket: 1 notary, 64-hop 32-of-32 P2WPKH lineage (TYP)', W.ticket(TYP, [W.notarization(TYP, 'n0', 64)]), 'seallink-ticket/1')
meas('fraud Mode 2a: 64-hop 32-of-32 P2WPKH lineage (TYP)', W.m2(TYP, 64, '2a'), 'seallink-log-fraud/1')
meas('ticket: 32 notaries, 0 hops, 32-key role (TYP)', W.ticket(TYP, [W.notarization(TYP, 'n%02d' % i, 0) for i in range(32)]), 'seallink-ticket/1')
meas('ticket: release + 1 notary, both 64-hop P2WPKH lineages (TYP)',
     W.ticket(TYP, [W.notarization(TYP, 'n0', 64)], release_hops=64), 'seallink-ticket/1')
json.dump(rows, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'measurements_wire_budgets_d23.json'), 'w'), indent=1)
