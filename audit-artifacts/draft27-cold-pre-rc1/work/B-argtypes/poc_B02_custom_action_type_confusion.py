#!/usr/bin/env python3
"""PoC B-02: SBUG-001-class attenuation break still reachable for locally-profiled (custom) actions.

D27-FORK-2 makes `eq`/`in <= prefix`/`suffix` depend on the DECLARED arg type ("string" vs "uint53"), on the
premise that a "string"-declared argument always carries a JSON string.  Nothing enforces that premise for
custom actions in the reference, and the normative text does not operationalise it:

  * reference `Tier1Verifier.verify_invocation` validates `args_schema` only for registry actions
    (tools/seallink_verifier.py:2815-2823, `ACTION_PROFILES.get(act)`); a local
    `ActionProfileOverride.args_schema` is never applied on the invocation path (it IS applied on the
    bearer-session path, seallink_verifier.py:22780-22786);
  * `seallink_ref.match_predicate` coerces ANY non-negative uint53 JSON integer for eq/in/not_in/range,
    ignoring the declared type (SPEC-01 §6.2 says "schema-typed ... uint53", registry/constraints.json
    match_rule has no type condition at all);
  * nothing requires `ActionProfileOverride.arg_types` to agree with `args_schema`.

Each variant reuses the release's own S3 builder (sbug001_variants.build_case) and runs through the real
harness `build_security_suite.execute_security_case`.  The decisive comparison is the SAME signed argument
vector presented (a) under the parent/root grant (depth 1) and (b) under the child grant (depth 2):
SL-WIRE-017 requires (b) ⊆ (a).

Prints RESULT: CONFIRMED when at least one argument vector is REFUSED under the parent but ADMITTED under
the child, or a local args_schema violation is ADMITTED on the invocation path.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sbug001_variants as V  # noqa: E402

sl = V.sl


def ov(**kw):
    o = copy.deepcopy(V.BASE_OVERRIDE)
    for k, v in kw.items():
        if v is None:
            o.pop(k, None)
        else:
            o[k] = v
    return o


print("sanity (release rows rebuilt):", json.dumps(V.reproduce_release_rows()))
print("primitive: match(prefix('1'), 10) =", sl.match_predicate({"prefix": "1"}, 10),
      "| match(eq('10'), 10) =", sl.match_predicate({"eq": "10"}, 10),
      "| match(in(['10','11']), 11) =", sl.match_predicate({"in": ["10", "11"]}, 11))

variants = [
    # name, parent where, child where, args, override
    ("V3 folder:'string' in arg_types AND args_schema; int arg; eq<=prefix", {"folder": {"prefix": "1"}}, {"folder": {"eq": "10"}}, {"folder": 10, "page": 10}, ov()),
    ("V4 folder:'string' in arg_types; NO args_schema; int arg; eq<=prefix", {"folder": {"prefix": "1"}}, {"folder": {"eq": "10"}}, {"folder": 10, "page": 10}, ov(args_schema=None)),
    ("V5 page declared 'string' (args_schema: integer); eq<=prefix on page", {"page": {"prefix": "1"}}, {"page": {"eq": "10"}}, {"folder": "Invoices", "page": 10}, ov(arg_types={"folder": "string", "page": "string"})),
    ("V8 folder:'string'; NO args_schema; in<=prefix; int arg 11", {"folder": {"prefix": "1"}}, {"folder": {"in": ["10", "11"]}}, {"folder": 11, "page": 10}, ov(args_schema=None)),
    ("V9 folder:'string'; NO args_schema; eq<=suffix; int arg", {"folder": {"suffix": "0"}}, {"folder": {"eq": "10"}}, {"folder": 10, "page": 10}, ov(args_schema=None)),
]
breaks = []
for name, pw, cw, args, o in variants:
    tag = name.split()[0]
    parent_res = V.run(V.build_case(tag + "-d1", pw, cw, args, override=o, depth1=True))
    child_res = V.run(V.build_case(tag + "-d2", pw, cw, args, override=o))
    flag = "  <-- child ADMITS what parent REFUSES" if (child_res[0] == "ADMIT" and parent_res == ("REFUSE", "INVOKE_CONSTRAINT_FAILED")) else ""
    print(f"{name:72s} parent(depth1)={parent_res} child(depth2)={child_res}{flag}")
    if flag:
        breaks.append(tag)

# local args_schema never enforced on the invocation path (no narrowing involved)
schema_viol = [
    ("V11 extra member not allowed by local args_schema (additionalProperties:false)", {"folder": "Invoices", "page": 10, "zzz": "x"}),
    ("V12 page:'10' (string) where local args_schema says integer", {"folder": "Invoices", "page": "10"}),
    ("V13 folder:10 (integer) where local args_schema says string", {"folder": 10, "page": 10}),
]
admitted_viol = []
for name, args in schema_viol:
    tag = name.split()[0]
    res = V.run(V.build_case(tag, {"folder": {"prefix": "Inv"}} if isinstance(args.get("folder"), str) else {"folder": {"eq": "10"}},
                             {"folder": {"eq": "Invoices"}} if isinstance(args.get("folder"), str) else {"folder": {"eq": "10"}}, args))
    print(f"{name:72s} -> {res}   (SPEC-06 §4 Step 1 'profile argument schema' -> expected WIRE_MEMBER)")
    if res[0] == "ADMIT":
        admitted_viol.append(tag)

src = open(os.path.join(V.WT, "tools/seallink_verifier.py"), encoding="utf-8").read().splitlines()
print("evidence seallink_verifier.py:2817:", src[2816].strip())
print("evidence seallink_verifier.py:22782:", src[22781].strip())
print("attenuation breaks:", breaks, "| local-args_schema violations admitted:", admitted_viol)
print("RESULT: CONFIRMED" if (breaks or admitted_viol) else "RESULT: REFUTED")
