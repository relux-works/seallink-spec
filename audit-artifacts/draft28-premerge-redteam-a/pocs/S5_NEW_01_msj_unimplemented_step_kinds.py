#!/usr/bin/env python3
"""S5-NEW-01: `multi_step_journal` step kinds promised by RUNNERS.md and the closed runner contract are not
implemented by the reference runner (schema-valid case -> uncaught ValueError instead of a verdict).

ID:        S5-NEW-01 (new; journal runner / conformance-harness contract)
Class:     II (normative runner contract + closed schema vs reference harness)
Severity:  LOW (harness only: no shipped vector uses these step kinds today, but any future vector that does
           cannot be executed by the Python reference runner, so Go/Rust and Python cannot agree on it)

Claim
-----
vectors/RUNNERS.md:270 (`multi_step_journal` row, §4.6) lists the step kinds
`{"invocation", ..., "replay_restart", "log_checkpoint", "migration", "recovery" [appends a recovery entry],
"session_open", "bearer_session"}`, and the closed schema
schemas/runner-contract.schema.json#/$defs/MultiStepJournalStep enumerates the same 16 kinds (with
`fenced_at`, `new_write_token`, `boundary_height`, `boundary_header_time`, `session_open`, `token` properties).
The reference runner tools/build_security_suite.py:1348-1558 implements only 13 of them and raises
`ValueError("Unknown multi_step_journal op: ...")` (tools/build_security_suite.py:1558) for `recovery` and
`session_open`, so a case that validates against `SecurityCase` escapes `execute_security_case` as an exception.
The step schema is also internally incomplete: a `recovery` step cannot carry `prev_write_token` /
`block_hash` (both needed by `FencedJournal.append("recovery")`, SPEC-06:223) and a `bearer_session` step cannot
carry the mandatory `slot_binding` (SPEC-06:194).

Anchors:   vectors/RUNNERS.md:270; schemas/runner-contract.schema.json#/$defs/MultiStepJournalStep (`kind` enum);
           tools/build_security_suite.py:1348-1558 (dispatch), :1558 (raise).
Fix:       Either implement the three step kinds in the reference runner (deriving prev_write_token from the
           journal and requiring block_hash / slot_binding in the schema) or drop them from RUNNERS:270 and the
           `MultiStepJournalStep.kind` enum.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402,F401
import seallink_verifier as sv  # noqa: E402,F401
from jsonschema import Draft202012Validator  # noqa: E402  (hash-pinned validator from tools/requirements-ci.txt)
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402

ID = "S5-NEW-01"


def check(cond: bool, msg: str) -> None:
    if not cond:
        print(f"FAIL: {msg}")
        print(f"RESULT: NOT-REPRODUCED {ID}")
        sys.exit(1)
    print(f"ok: {msg}")


# Strict Draft 2020-12 validator over the closed schemas, every document registered under its own $id.
docs = [json.loads(p.read_text(encoding="utf-8"))
        for p in sorted((ROOT / "schemas").glob("*.schema.json")) + sorted((ROOT / "conformance" / "schemas").glob("*.schema.json"))]
registry = Registry().with_resources([(d["$id"], Resource.from_contents(d, default_specification=DRAFT202012)) for d in docs])
rc = json.loads((ROOT / "schemas" / "runner-contract.schema.json").read_text(encoding="utf-8"))
case_validator = Draft202012Validator({"$ref": rc["$id"] + "#/$defs/SecurityCase"}, registry=registry)
step_kinds = rc["$defs"]["MultiStepJournalStep"]["properties"]["kind"]["enum"]

runners_270 = (ROOT / "vectors" / "RUNNERS.md").read_text(encoding="utf-8").splitlines()[269]
check(runners_270.startswith("| `multi_step_journal` |") and '"recovery" [appends a `recovery` entry]' in runners_270
      and '"session_open"' in runners_270 and '"bearer_session"' in runners_270,
      "RUNNERS.md:270 promises recovery / session_open / bearer_session multi_step_journal steps")
check({"recovery", "session_open", "bearer_session"} <= set(step_kinds),
      "closed MultiStepJournalStep.kind enum contains recovery / session_open / bearer_session")

vec = json.loads((ROOT / "vectors" / "security-conformance-03-grants-sessions-modules.json").read_text(encoding="utf-8"))
base = copy.deepcopy(next(c for c in vec["cases"] if c["runner"] == "multi_step_journal"))
chain = next(s["chain"] for s in base["inputs"]["steps"] if "chain" in s)

# Control: an untouched shipped case is schema-valid and yields a verdict tuple.
check(not list(case_validator.iter_errors(base)), f"[control] shipped case {base['id']} validates against SecurityCase")
check(bss.execute_security_case(copy.deepcopy(base)) == ("ADMIT", None), "[control] reference runner returns a verdict for it")

for kind, extra in (("recovery", {"fenced_at": 1795220000, "new_write_token": 2, "boundary_height": 0, "boundary_header_time": 0}),
                    ("session_open", {"session_open": {}})):
    case = copy.deepcopy(base)
    case["inputs"]["steps"].append({"label": f"new-{kind}", "kind": kind, "chain": copy.deepcopy(chain),
                                    "want_verdict": "REFUSE", "want_refusal": "SESSION_INVALID", **extra})
    errs = list(case_validator.iter_errors(case))
    check(not errs, f"[divergence] case with a `{kind}` step is VALID against the closed SecurityCase schema")
    try:
        out = bss.execute_security_case(case)
        raised = None
    except ValueError as exc:  # the public runner lets the exception escape
        out, raised = None, str(exc)
    print(f"   execute_security_case -> {out!r}, raised={raised!r}")
    check(raised == f"Unknown multi_step_journal op: {kind}",
          f"[divergence] reference runner raises instead of executing the promised `{kind}` step")

# Internal incompleteness of the step schema (fields the step needs cannot even be expressed).
step_props = set(rc["$defs"]["MultiStepJournalStep"]["properties"])
check(not {"prev_write_token", "block_hash", "slot_binding"} & step_props,
      "MultiStepJournalStep cannot carry recovery prev_write_token/block_hash nor bearer slot_binding")

print(f"RESULT: CONFIRMED {ID}")
sys.exit(0)
