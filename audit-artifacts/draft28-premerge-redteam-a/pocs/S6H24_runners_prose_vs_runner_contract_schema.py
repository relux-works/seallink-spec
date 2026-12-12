"""
ID(s): S6-H24 (covers contradictions S6-C4, S6-C5, S6-C6)
Class: II (RUNNERS.md prose vs schemas/runner-contract.schema.json, both normative)
Severity: LOW (no current vector exercises the prose-only inputs; clean-room ABI drift)

Claims (each checked below):
  C4a RUNNERS.md:81 / :252 - credential `supported_kinds`: explicit `null` = "Same as omitted";
      runner-contract SecurityCase/allOf/10 (MatrixCase/allOf/4) types it {"type":"array"}: null is schema-invalid.
  C4b RUNNERS.md:84 / :276 - session_lifecycle per-step `manifests`: "Explicit null overrides the
      top-level default to None"; $defs/SessionLifecycleStep/properties/manifests is {"type":"object"}.
  C4c RUNNERS.md:78 - the "Explicit null Behavior" cell of `log_checkpoint.is_head` reads
      "`trusted_origin_issuer_pins`" (garbled); schema SecurityCase/allOf/18 allows boolean only.
  C5  RUNNERS.md:253 lists `require_custody_chain` as optional for `notary_act` with Suites "Both";
      MatrixCase/allOf/9 (notary_act) has additionalProperties:false and no such property.
  C6  RUNNERS.md:103 promises field formats "verbatim with schemas/runner-contract.schema.json" but
      SessionSeed (:111) omits member_entry_seal, LogHeadSeed (:113) omits tea_verified_at and
      ExecutorCfg (:122) omits host_id, all present in the schema (no current vector sets them in
      those three structures, so a closed-struct clean-room runner built from the prose is not yet
      caught by the corpus).

Spec anchors: vectors/RUNNERS.md:78,81,84,103,111,113,122,252,253,276; schemas/runner-contract.schema.json
Code anchors: (spec-only divergence; tools/speclint.py:3297-3349 audits RUNNERS sec.4 key sets but not
  sec.2.0 null semantics, the sec.2.2 field lists, or the Matrix-vs-"Both" suite column)

Paired control: the same validators accept the unmodified published cases (validation is live), and
  fields the prose DOES list (e.g. SessionSeed.closed, LogHeadSeed.max_seq) are present in both.

Proposed minimal fix: align the prose with the schema (or the schema with the prose): drop/permit
  null, fix the is_head cell, add require_custody_chain to MatrixCase notary_act or mark it
  Security-only, and add the three missing fields to the sec. 2.2 lists.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

from jsonschema import Draft202012Validator  # noqa: E402
from referencing import Registry, Resource  # noqa: E402
from referencing.jsonschema import DRAFT202012  # noqa: E402

ID = "S6-H24"


def walk(obj, key):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key:
                yield v
            yield from walk(v, key)
    elif isinstance(obj, list):
        for it in obj:
            yield from walk(it, key)


def main() -> int:
    res = []
    for p in sorted((ROOT / "schemas").glob("*.schema.json")) + sorted((ROOT / "conformance" / "schemas").glob("*.schema.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        res.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)))
    reg = Registry().with_resources(res)
    rc = json.loads((ROOT / "schemas/runner-contract.schema.json").read_text(encoding="utf-8"))
    D = rc["$defs"]
    sec_val = Draft202012Validator({"$ref": f"{rc['$id']}#/$defs/SecurityCase"}, registry=reg)
    mat_val = Draft202012Validator({"$ref": f"{rc['$id']}#/$defs/MatrixCase"}, registry=reg)
    md = (ROOT / "vectors/RUNNERS.md").read_text(encoding="utf-8").splitlines()

    shards = {}
    for name in ("security-conformance-01-wire-identity-origin.json", "security-conformance-02-logs-contracts-spv.json",
                 "security-conformance-03-grants-sessions-modules.json"):
        shards[name] = json.loads((ROOT / "vectors" / name).read_text(encoding="utf-8"))["cases"]
    allsec = [c for cs in shards.values() for c in cs]
    matrix = json.loads((ROOT / "vectors/refusal-coverage-matrix.json").read_text(encoding="utf-8"))["cases"]
    by_runner = lambda cs, r: [c for c in cs if c.get("runner") == r]  # noqa: E731

    results = {}
    # C4a
    cred = by_runner(allsec, "credential")[0]
    c4a = copy.deepcopy(cred)
    c4a["inputs"]["supported_kinds"] = None
    results["C4a supported_kinds:null prose-legal, schema-invalid"] = (
        "(`null`/absent => no kind restriction) | Same as omitted" in md[80].replace("|", " | ").replace("  ", " ") or "Same as omitted" in md[80]
    ) and sec_val.is_valid(cred) and not sec_val.is_valid(c4a)
    # C4b
    sl_case = next(c for c in by_runner(allsec, "session_lifecycle") if c["inputs"].get("steps"))
    c4b = copy.deepcopy(sl_case)
    c4b["inputs"]["steps"][0]["manifests"] = None
    results["C4b step.manifests:null prose-legal, schema-invalid"] = (
        "Explicit `null` overrides the top-level default to `None`" in md[83]) and sec_val.is_valid(sl_case) and not sec_val.is_valid(c4b)
    # C4c
    cells = [c.strip() for c in md[77].strip().strip("|").split("|")]
    is_head_schema = next(br["then"]["properties"]["inputs"]["properties"]["is_head"] for br in D["SecurityCase"]["allOf"]
                          if br["if"]["properties"]["runner"]["const"] == "log_checkpoint")
    results["C4c is_head explicit-null cell garbled"] = cells[:2] == ["`log_checkpoint`", "`is_head`"] and cells[3] == "`trusted_origin_issuer_pins`" \
        and is_head_schema == {"type": "boolean"}
    # C5
    mat_notary = by_runner(matrix, "notary_act")[0]
    c5 = copy.deepcopy(mat_notary)
    c5["inputs"]["require_custody_chain"] = True
    results["C5 Matrix notary_act require_custody_chain listed for Both, schema-invalid"] = (
        "| `notary_act` | Both |" in md[252] and "`require_custody_chain`" in md[252]) and mat_val.is_valid(mat_notary) and not mat_val.is_valid(c5)
    # C6
    in_schema = ("member_entry_seal" in D["SessionSeed"]["properties"], "tea_verified_at" in D["LogHeadSeed"]["properties"],
                 "host_id" in D["ExecutorCfg"]["properties"])
    in_prose = ("member_entry_seal" in md[110], "tea_verified_at" in md[112], "host_id" in md[121])
    used_tea = sum(1 for c in allsec for lh in walk(c.get("inputs", {}), "log_heads") if isinstance(lh, dict)
                   for v in lh.values() if isinstance(v, dict) and "tea_verified_at" in v)
    used_host = sum(1 for c in allsec for ec in walk(c.get("inputs", {}), "executor_cfg") if isinstance(ec, dict) and "host_id" in ec)
    results["C6 'verbatim' claim but 3 schema fields absent from the prose field lists"] = (
        "verbatim with `schemas/runner-contract.schema.json`" in md[102]) and all(in_schema) and not any(in_prose)
    print(f"[info] current vector usage inside those structures: LogHeadSeed.tea_verified_at={used_tea}, ExecutorCfg.host_id={used_host}")

    for k, v in results.items():
        print(f"[defect] {k}: {v}")
    control = ("`closed`" in md[110] and "closed" in D["SessionSeed"]["properties"]
               and "`max_seq`" in md[112] and "max_seq" in D["LogHeadSeed"]["properties"]
               and sec_val.is_valid(cred) and mat_val.is_valid(mat_notary) and sec_val.is_valid(sl_case))
    print(f"[control] listed fields agree and published cases validate: {control}")
    if all(results.values()) and control:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
