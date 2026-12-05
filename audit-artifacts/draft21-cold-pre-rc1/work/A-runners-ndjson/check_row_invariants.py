#!/usr/bin/env python3
"""Task 2: row invariants of the reference canonical NDJSON (RUNNERS.md §7.1/§7.2).

Checks every row of the reference NDJSON:
  (a) jsonschema Draft 2020-12 validation against
      schemas/runner-contract.schema.json#/$defs/CanonicalNdjsonRow (referencing Registry),
  (b) §7.1 invariant: verdict == "REFUSE"  <=>  refusal_code is a non-empty code registered
      in registry/refusal-codes.json; every non-REFUSE row has refusal_code == "",
  (c) §7.1 per-suite-class verdict enum (direct: PASS/FAIL/REFUSE; runner/trace: ADMIT*/UNCERTAIN/REFUSE),
      FAIL only on predicate_matches rows,
  (d) id uniqueness per suite, suite names == floor.json required_vector_suites, suite order,
  (e) byte canonicality: each line == Restricted JCS(row) + LF, UTF-8, no BOM/CR,
  (f) ok == true on every row and no ok:true row contradicts the vector's expected fields
      (security: expected_verdict/expected_refusal; matrix: expected_refusal; direct/trace via
      the clean-room generator in --adopt-reference-quirks mode).
Also probes what CanonicalNdjsonRow does NOT enforce (registered code, per-class verdict, suite enum).

Run from repo root:  <venv-python> check_row_invariants.py [REF.ndjson]
"""
import hashlib
import json
import os
import sys
import importlib.util

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

REF = sys.argv[1] if len(sys.argv) > 1 else "/tmp/claude-1001/s/447856876254/scratchpad/runs/full.ndjson"
HERE = os.path.dirname(os.path.abspath(__file__))


def build_registry():
    res = []
    paths = [os.path.join("schemas", f) for f in sorted(os.listdir("schemas")) if f.endswith(".schema.json")]
    paths.append("conformance/schemas/chainview.schema.json")
    for p in paths:
        with open(p, encoding="utf-8") as f:
            s = json.load(f)
        res.append((s["$id"], Resource.from_contents(s)))
    return Registry().with_resources(res)


def main():
    reg = build_registry()
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))
    row_schema = {"$schema": "https://json-schema.org/draft/2020-12/schema",
                  "$ref": rc["$id"] + "#/$defs/CanonicalNdjsonRow"}
    V = Draft202012Validator(row_schema, registry=reg)
    codes = {c["code"] for c in json.load(open("registry/refusal-codes.json"))["codes"]}
    floor = json.load(open("conformance/floor.json"))
    suites = floor["required_vector_suites"]
    DIRECT = {"constraints-and-schemas.json", "ledger-scripts-and-opreturn.json", "wire-jcs-and-hashes.json"}
    DIRECT_V = {"PASS", "FAIL", "REFUSE"}
    RUNNER_V = {"ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "UNCERTAIN", "REFUSE"}

    raw = open(REF, "rb").read()
    problems = []
    stats = {}
    stats["sha256"] = hashlib.sha256(raw).hexdigest()
    stats["bom"] = raw.startswith(b"\xef\xbb\xbf")
    stats["cr_bytes"] = raw.count(b"\r")
    stats["ends_with_lf"] = raw.endswith(b"\n")
    text = raw.decode("utf-8")
    lines = text.split("\n")
    assert lines[-1] == ""
    lines = lines[:-1]
    stats["rows"] = len(lines)

    gen_spec = importlib.util.spec_from_file_location("gen", os.path.join(HERE, "cleanroom_expected_ndjson.py"))
    gen = importlib.util.module_from_spec(gen_spec)
    gen_spec.loader.exec_module(gen)

    seen = {}
    schema_fail = 0
    inv_fail = 0
    class_fail = 0
    canon_fail = 0
    ok_false = 0
    suite_seq = []
    for n, line in enumerate(lines, 1):
        row = json.loads(line)
        errs = list(V.iter_errors(row))
        if errs:
            schema_fail += 1
            problems.append("schema L%d %s" % (n, errs[0].message))
        if gen.jcs(row) != line:
            canon_fail += 1
            problems.append("non-canonical L%d" % n)
        v, c, s = row["verdict"], row["refusal_code"], row["suite"]
        if (v == "REFUSE") != (c != ""):
            inv_fail += 1
            problems.append("invariant L%d" % n)
        if v == "REFUSE" and c not in codes:
            inv_fail += 1
            problems.append("unregistered code L%d %s" % (n, c))
        if s not in suites:
            problems.append("unknown suite L%d %s" % (n, s))
        allowed = DIRECT_V if s in DIRECT else RUNNER_V
        if v not in allowed:
            class_fail += 1
            problems.append("verdict class L%d %s %s" % (n, s, v))
        if v == "FAIL" and not row["id"].startswith("predicate_matches#"):
            class_fail += 1
            problems.append("FAIL outside predicate_matches L%d" % n)
        if row["ok"] is not True:
            ok_false += 1
        key = (s, row["id"])
        if key in seen:
            problems.append("duplicate id L%d dup of L%d %s" % (n, seen[key], key))
        seen[key] = n
        if not suite_seq or suite_seq[-1] != s:
            suite_seq.append(s)
    stats.update(schema_fail=schema_fail, invariant_fail=inv_fail, verdict_class_fail=class_fail,
                 non_canonical_lines=canon_fail, ok_false_rows=ok_false,
                 suite_order_matches_floor=(suite_seq == suites),
                 duplicate_ids=sum(1 for p in problems if p.startswith("duplicate")))

    # (f) contradiction check against vector-documented expectations
    exp_lines, _ = gen.generate(strict=False)  # default: RUNNERS-literal (see generator)
    gen.ADOPT_QUIRKS = True
    gen.UNDETERMINED_NOTES.clear()
    q_lines, _ = gen.generate(strict=True)
    gen.ADOPT_QUIRKS = False
    exp = {}
    for l in q_lines:
        r = json.loads(l)
        exp[(r["suite"], r["id"])] = (r["verdict"], r["refusal_code"])
    contradict = []
    not_pinned = []
    for l in lines:
        r = json.loads(l)
        k = (r["suite"], r["id"])
        if k not in exp:
            contradict.append(("no-expectation-row", k))
            continue
        ev, ec = exp[k]
        if ev == "UNDETERMINED":
            not_pinned.append(k)
            continue
        if r["ok"] and (r["verdict"], r["refusal_code"]) != (ev, ec):
            contradict.append(("contradiction", k, (r["verdict"], r["refusal_code"]), (ev, ec)))
    stats["ok_true_rows_contradicting_vector"] = len(contradict)
    stats["rows_without_vector_pinned_verdict"] = [list(k) for k in not_pinned]

    # (g) probe what the row schema does NOT enforce
    probes = {
        "REFUSE with unregistered code NOT_A_REAL_CODE": {"id": "x", "ok": True, "refusal_code": "NOT_A_REAL_CODE", "suite": "security-conformance.json", "verdict": "REFUSE"},
        "PASS verdict in runner suite security-conformance.json": {"id": "x", "ok": True, "refusal_code": "", "suite": "security-conformance.json", "verdict": "PASS"},
        "ADMIT verdict in direct suite wire-jcs-and-hashes.json": {"id": "x", "ok": True, "refusal_code": "", "suite": "wire-jcs-and-hashes.json", "verdict": "ADMIT"},
        "suite not in floor.json (bogus.json)": {"id": "x", "ok": True, "refusal_code": "", "suite": "bogus.json", "verdict": "ADMIT"},
        "FAIL outside predicate_matches": {"id": "jcs_positive#x", "ok": True, "refusal_code": "", "suite": "wire-jcs-and-hashes.json", "verdict": "FAIL"},
        "ok:true REFUSE with empty code (must be rejected)": {"id": "x", "ok": True, "refusal_code": "", "suite": "security-conformance.json", "verdict": "REFUSE"},
        "ADMIT with non-empty code (must be rejected)": {"id": "x", "ok": True, "refusal_code": "WIRE_SIZE", "suite": "security-conformance.json", "verdict": "ADMIT"},
    }
    probe_res = {}
    for name, row in probes.items():
        probe_res[name] = "ACCEPTED by CanonicalNdjsonRow" if V.is_valid(row) else "rejected"
    stats["schema_probes"] = probe_res

    print(json.dumps(stats, indent=1))
    for p in problems[:50]:
        print("PROBLEM", p)
    for c in contradict[:20]:
        print("CONTRADICT", c)
    clean = (schema_fail == 0 and inv_fail == 0 and class_fail == 0 and canon_fail == 0 and ok_false == 0
             and not contradict and stats["duplicate_ids"] == 0 and stats["suite_order_matches_floor"]
             and not stats["bom"] and stats["cr_bytes"] == 0 and stats["ends_with_lf"])
    print("ROW-INVARIANTS:", "CLEAN" if clean else "VIOLATIONS")


if __name__ == "__main__":
    main()
