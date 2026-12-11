#!/usr/bin/env python3
"""W-NEW-1 — executor-local action profile `args_schema` is not enforced on the signed-invocation path.

Reference-only defect (a spec-conformant implementation refuses), LOW.

Spec: SPEC-06:128 Step 1 "Invocation wire check: ... closed schema, ... profile argument schema ... -> WIRE_*";
SPEC-06:166 Step 11a admits actions from "registry/actions.json (or explicit local extension config)";
vectors/RUNNERS.md §2.2 + schemas/runner-contract.schema.json ActionProfileOverride carry `args_schema` for local
profiles. Code: Step 8 only validates `ACTION_PROFILES.get(act)["args_schema"]` (registry) —
tools/seallink_verifier.py:2815-2823 — so a LOCAL profile's schema is ignored by admit_and_reserve, while
verify_bearer_session validates `act_meta.args_schema` where act_meta = registry OR local (:22600, :22780-22786).
Effect: arguments that violate the executor's own declared schema (wrong JSON type for a `uint53` argument the
D27-FORK-2 guard reasons about, undeclared extra arguments despite additionalProperties:false) are admitted, reserved
and handed to the effect; the same arguments are refused on the bearer-session path and on registry actions.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sv = U.H, U.sv
R = H.Result("W-NEW-1")
PW, CW = {"folder": {"prefix": "Inv"}}, {"folder": {"eq": "Invoices"}}   # valid string narrowing (published control)
PROFILE = U.paged_read_profile()
SCHEMA = PROFILE["args_schema"]

R.check("CTRL schema-valid args admitted", H.run(U.depth2_local(PW, CW, {"folder": "Invoices", "page": 10}, tag="wn1-ok")), ("ADMIT", None))
bad_args = [
    ("page as JSON string (declared uint53 / integer)", {"folder": "Invoices", "page": "10"}),
    ("undeclared extra argument (additionalProperties:false)", {"folder": "Invoices", "page": 10, "cmd": "rm -rf /"}),
    ("page as boolean", {"folder": "Invoices", "page": True}),
]
from jsonschema import Draft202012Validator  # noqa: E402  (hash-pinned 4.23.0, same as the reference)

for i, (lbl, args) in enumerate(bad_args):
    R.check(f"executor's own local schema rejects: {lbl}", Draft202012Validator(SCHEMA).is_valid(args), False)
    R.check(f"EXPL admit_and_reserve ADMITS: {lbl}", H.run(U.depth2_local(PW, CW, args, tag=f"wn1-{i}")), ("ADMIT", None))

# Side defect: the bearer path calls validate_against_schema(act_meta["args_schema"], ...) (:22782-22785), which only
# accepts string refs; an object args_schema (allowed by runner-contract ActionProfileOverride.args_schema oneOf
# string|object, and used by the published d27-sbug001 vectors) raises instead of refusing.
try:
    sv.validate_against_schema(SCHEMA, {"folder": "x", "page": 1}, require_jsonschema=True)
    raised = None
except TypeError as exc:  # unhashable dict used as a cache key
    raised = type(exc).__name__
R.check("NOTE validate_against_schema(object schema) raises (bearer path would crash, not refuse)", raised, "TypeError")

# Related (weaker: SPEC-01:167 scopes the operator MUST to registry actions only): the local profile's own
# allowed_where_predicates (folder: eq|prefix) is ignored as well — Step 9b.5 consults ACTION_PROFILES only (:3108-3117).
nf = U.depth2_local({"folder": {"not_in": ["Secret"]}}, {"folder": {"not_in": ["Secret"]}}, {"folder": "Invoices", "page": 10}, tag="wn1-op")
R.check("OBS local allowed_where_predicates ignored: folder not_in admitted", H.run(nf), ("ADMIT", None))

reg = U.depth1_inv([{"action": "mail/list", "target": "mailbox:id/alice:work", "where": {"folder": {"eq": "Invoices"}}}],
                   "mail/list", {"folder": "Invoices", "page": 0, "cmd": "x"}, nonce_tag="wn1-reg")
R.check("CTRL registry action with extra argument refused at Step 1/8", H.run(reg), ("REFUSE", "WIRE_MEMBER"))

R.finish("REFERENCE DEFECT LOW CONFIRMED")
