"""S1-H12 -- local action profiles: declared `arg_types` vs runtime/`args_schema` typing lets a child capability widen its parent.

Class:    II (spec/registry divergence on what "schema-typed" means, and no consistency rule between a
          local profile's `arg_types` and `args_schema`; the reference trusts both independently)
Severity: LOW (needs an executor-local profile whose `arg_types` disagree with its `args_schema` or
          that omits `args_schema`; then a delegatee obtains authority its parent never had)

Claim
-----
Narrowing uses the *declared* local `arg_types` (prefix/suffix parents may be narrowed by eq/in
children only when the declared type is "string", D27-FORK-2), while matching uses the *runtime*
JSON type (eq/in coerce non-negative uint53 integers to canonical uint64 strings).  With a local
profile declaring `page: "string"` but an `args_schema` that types `page` as integer (or no
`args_schema`), parent `page prefix("1")` statically "contains" child `page eq("10")`; the
invocation `page: 10` (integer) matches the child, although the parent can never match an integer
`page` (prefix matches strings only).  The delegated child therefore authorizes an argument value
the parent grant does not authorize (SL-WIRE-017 attenuation violated).
SPEC-01:177 only allows the integer coercion for a "schema-typed non-negative uint53" argument;
registry/constraints.json `match_rule` (and the reference) use the runtime `isinstance(arg, int)`.

Spec anchors
------------
* spec/SPEC-01-wire-and-crypto.md:177 (eq match: "v is a schema-typed non-negative uint53 integer").
* spec/SPEC-01-wire-and-crypto.md:185, :187 (local profile `arg_types` drive narrowing; "validate
  its args_schema"; no consistency requirement between the two).
* registry/constraints.json predicates[eq].match_rule (runtime `isinstance(arg, int)`).

Code anchors
------------
* tools/seallink_verifier.py:19404-19428 (`_arg_types_by_action` / `_capability_narrows` use local arg_types).
* tools/seallink_verifier.py:20068-20075 (local `args_schema` validated only when present).
* tools/seallink_verifier.py:20208, 20237-20244 (only *leaf* capabilities are matched at runtime).
* tools/seallink_ref.py:3374-3383 (`match_predicate` eq coercion on runtime int), 3437-3445 (prefix narrowing by arg_type).

Proposed minimal fix
--------------------
Derive the narrowing type from the profile's `args_schema` (or refuse profiles whose `arg_types` and
`args_schema` disagree / whose `args_schema` is absent while `arg_types` claims "string"), and make
eq/in integer coercion conditional on the declared type being uint53 (as SPEC-01:177 says).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

ID = "S1-H12"
ACTION = "org.example/paged-read"


def load(cid: str) -> dict:
    data = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text("utf-8"))
    for case in data["cases"]:
        if case["id"] == cid:
            return copy.deepcopy(case)
    raise SystemExit(f"missing vector {cid}")


def main() -> int:
    ok = True
    base = load("d27-sbug001-uint53-eq-prefix-narrowing-refuse")
    grants = base["inputs"]["bundle"]["grants"]
    wheres = [cap.get("where") for g in grants for cap in g["payload"]["capabilities"]]
    args = base["inputs"]["invocation"]["payload"]["arguments"]
    print(f"[info] signed grants (unchanged): parent where={wheres[0]}, child where={wheres[1]}; invocation arguments={args}")
    prof = base["inputs"]["executor_cfg"]["action_profiles"][ACTION]
    print(f"[info] local profile: arg_types.page={prof['arg_types']['page']!r}, args_schema.page={prof['args_schema']['properties']['page']}")

    ctrl = bss.execute_security_case(base)
    print(f"[control] consistent local profile (page declared uint53): {ctrl}")
    ok &= ctrl == ("REFUSE", "GRANT_CHILD_WIDER")

    mis = copy.deepcopy(base)
    mis["inputs"]["executor_cfg"]["action_profiles"][ACTION]["arg_types"]["page"] = "string"
    r_mis = bss.execute_security_case(mis)
    print(f"[defect] arg_types.page='string' while args_schema types page as integer: {r_mis}")
    ok &= r_mis == ("ADMIT", None)

    noschema = copy.deepcopy(mis)
    del noschema["inputs"]["executor_cfg"]["action_profiles"][ACTION]["args_schema"]
    r_ns = bss.execute_security_case(noschema)
    print(f"[defect] arg_types.page='string' and no args_schema: {r_ns}")
    ok &= r_ns == ("ADMIT", None)

    ctrl2 = bss.execute_security_case(load("d28-local-args-type-refuse"))
    print(f"[control] arg_types.page='string' with a matching string args_schema (vector d28-local-args-type-refuse): {ctrl2}")
    ok &= ctrl2 == ("REFUSE", "WIRE_MEMBER")

    parent_match = sl.match_predicate(wheres[0]["page"], args["page"])
    child_match = sl.match_predicate(wheres[1]["page"], args["page"])
    print(f"[defect] the admitted argument page={args['page']!r} matches child {wheres[1]['page']}: {child_match}; "
          f"matches parent {wheres[0]['page']}: {parent_match}  -> child authorizes what the parent does not")
    ok &= child_match is True and parent_match is False
    if ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
