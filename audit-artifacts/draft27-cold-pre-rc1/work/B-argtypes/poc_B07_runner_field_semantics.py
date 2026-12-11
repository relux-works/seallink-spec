#!/usr/bin/env python3
"""PoC B-07 (LOW): D27-FIX-08 runner fields are schema-correct but their semantics are only partially written.

(a) MultiStepJournalStep.expect_root_log_id is accepted by the closed schema on EVERY step kind, RUNNERS.md §4.6
    lists it among generic post-conditions without saying what it is compared to; the reference harness only
    evaluates it on `log_checkpoint` steps (res.details.root_log_id) and silently ignores it elsewhere.
    Probe: put a bogus expect_root_log_id on a `record_closure` step of a pinned ADMIT case -> still schema-valid
    and still ADMIT in the reference (a blind runner that asserts it generically would REFUSE).
(b) journal_cas_fence with BOTH append_kind and use_closure_helper:true is schema-valid (anyOf, not oneOf);
    precedence is only implied by a parenthetical in RUNNERS.md ("or record_closure when use_closure_helper == true").
RESULT: CONFIRMED when (a) and (b) are both observable.
"""
from __future__ import annotations

import copy
import glob
import json
import os
import sys

sys.dont_write_bytecode = True
WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-b")
sys.path.insert(0, os.path.join(WT, "tools"))
os.chdir(WT)
from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402

import build_security_suite as bss  # noqa: E402

docs = [json.load(open(f)) for f in sorted(glob.glob("schemas/*.schema.json")) + sorted(glob.glob("conformance/schemas/*.schema.json"))]
reg = Registry()
for d in docs:
    reg = reg.with_resource(d["$id"], Resource.from_contents(d, default_specification=DRAFT202012))
rc = next(d["$id"] for d in docs if d["$id"].endswith("/schemas/runner-contract.schema.json"))
V = Draft202012Validator({"$ref": rc + "#/$defs/SecurityCase"}, registry=reg)
S3 = json.load(open("vectors/security-conformance-03-grants-sessions-modules.json"))["cases"]

case = copy.deepcopy(next(c for c in S3 if c["id"] == "d10-l1-role-closure-idempotency-and-monotonic-tightening"))
base = bss.execute_security_case(copy.deepcopy(case))
case["inputs"]["steps"][0]["expect_root_log_id"] = "ab" * 32
valid_a = V.is_valid(case)
res_a = bss.execute_security_case(copy.deepcopy(case))
print(f"(a) record_closure step + bogus expect_root_log_id: schema_valid={valid_a} pinned={case['expected_verdict']} baseline={base} with_field={res_a}")
a_ok = valid_a and tuple(res_a) == tuple(base) and res_a[0] == "ADMIT"

jcf = copy.deepcopy(next(c for c in S3 if c["runner"] == "journal_cas_fence" and "append_kind" in c["inputs"] and "use_closure_helper" not in c["inputs"]))
jcf["inputs"]["use_closure_helper"] = True
valid_b = V.is_valid(jcf)
print(f"(b) journal_cas_fence append_kind={jcf['inputs']['append_kind']!r} + use_closure_helper:true -> schema_valid={valid_b}")
run = open("vectors/RUNNERS.md", encoding="utf-8").read()
print("RUNNERS.md defines expect_root_log_id comparison target for multi_step_journal:",
      "expect_root_log_id` =" in run or "expect_root_log_id` (" in run)
print("RESULT: CONFIRMED" if (a_ok and valid_b) else "RESULT: REFUTED")
