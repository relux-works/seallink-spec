#!/usr/bin/env python3
"""PoC B-04 (LOW): seallink_ref.capability_narrows(arg_types=None) and
check_whole_parent_budget_r85(arg_types_by_action=None) treat EVERY where-key as "string" (fail-open),
contrary to SPEC-01 §6.2 ("MUST fail closed ... on unknown/unregistered argument types"), while the verifier
wrapper passes `{}` (fail-closed).  Unreachable through Tier1Verifier today (all 12 call sites pass a map),
but it is a ref-vs-verifier API divergence and a trap for any new caller.
RESULT: CONFIRMED when the ref default admits the uint53 widening the verifier refuses.
"""
from __future__ import annotations

import os
import sys

sys.dont_write_bytecode = True
WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-b")
sys.path.insert(0, os.path.join(WT, "tools"))
os.chdir(WT)
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

p = {"action": "mail/list", "quotas": [], "target": "mailbox:id/a:w", "where": {"page": {"prefix": "1"}}}
c = {"action": "mail/list", "quotas": [], "target": "mailbox:id/a:w", "where": {"page": {"eq": "10"}}}
q = {"kind": "seallink/count", "max": "1", "resource": "r", "unit": "calls", "window": "term"}
d = {"groups": [{"ranges": [{"count": 1, "first": 0, "txid": "11" * 32}], "template": {"capabilities": [{**c, "quotas": [q]}]}}], "pools": [q]}
ref_cn = sl.capability_narrows(c, p)
ref_r85 = sl.check_whole_parent_budget_r85(d, parent_capabilities=[{**p, "quotas": [q]}])[0]
ver_cn = sv.Tier1Verifier._capability_narrows(c, p)
print("ref capability_narrows(c, p)            [default arg_types=None] ->", ref_cn)
print("ref check_whole_parent_budget_r85(...)   [default arg_types_by_action=None] ->", ref_r85)
print("verifier _capability_narrows(c, p)       [registry page=uint53] ->", ver_cn)
print("RESULT: CONFIRMED" if (ref_cn and ref_r85 and not ver_cn) else "RESULT: REFUTED")
