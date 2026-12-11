#!/usr/bin/env python3
"""X-02 — Python `bool ⊂ int` coercion in predicate matching (expected Class III).

Code: tools/seallink_ref.py:3365-3399 `match_predicate`: every integer branch is guarded by
`isinstance(arg, int) and not isinstance(arg, bool)`; `eq` requires `type(arg) is type(val)` before `==`.
Spec: SPEC-01:177-182 (bool never coerces; integers only via canonical uint64_str), registry/constraints.json
match_rule (`not isinstance(arg, bool)` on every integer branch).

Driven (a) directly through the library for every operator and (b) end-to-end through admit_and_reserve with an
executor-LOCAL extension action whose argument `n` is untyped (the opaque-arguments case X-02 worried about).
Side observation recorded for W-01 Variant 1: the reference matches an UNTYPED JSON integer against eq("1") —
registry-faithful but contrary to the prose's "schema-typed uint53" condition (consistency only, no widening).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl = U.H, U.sl
R = H.Result("X-02")

lib_cases = [
    ({"eq": "1"}, True), ({"eq": "0"}, False), ({"eq": "true"}, True), ({"in": ["0", "1"]}, True),
    ({"not_in": ["0"]}, True), ({"not_in": ["5"]}, False), ({"range": ["0", "1"]}, True), ({"range": ["0", "1"]}, False),
    ({"prefix": "T"}, True), ({"suffix": "e"}, True), ({"hash_eq": sl.sha256(b"True").hex()}, True),
]
for pred, arg in lib_cases:
    R.check(f"lib match_predicate({pred}, {arg!r})", sl.match_predicate(pred, arg), False)
R.check("lib eq(true) vs True (same type)", sl.match_predicate({"eq": True}, True), True)
R.check("lib eq(true) vs 1 (no int->bool)", sl.match_predicate({"eq": True}, 1), False)

LP = {"org.example/flag": U.local_mailbox_profile()}  # executor-local profile, `n` deliberately untyped


def inv(where: dict, n, tag: str) -> tuple:
    c = U.depth1_inv([{"action": "org.example/flag", "target": "mailbox:id/alice:work", "where": where}],
                     "org.example/flag", {"n": n}, local_profiles=LP, nonce_tag=tag)
    return H.run(c)


for i, (where, n) in enumerate([({"n": {"eq": "1"}}, True), ({"n": {"in": ["1"]}}, True),
                                ({"n": {"not_in": ["0"]}}, True), ({"n": {"range": ["0", "1"]}}, True),
                                ({"n": {"eq": True}}, 1)]):
    R.check(f"e2e where={where} arg n={n!r}", inv(where, n, f"x02-{i}"), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))
R.check("e2e CONTROL where n eq(true), arg n=true", inv({"n": {"eq": True}}, True, "x02-c1"), ("ADMIT", None))
R.check("e2e OBS (W-01 v1): UNTYPED n=1 matches eq('1') in the reference", inv({"n": {"eq": "1"}}, 1, "x02-c2"), ("ADMIT", None))

R.finish("CLASS III VERIFIED NO EXPLOIT")
