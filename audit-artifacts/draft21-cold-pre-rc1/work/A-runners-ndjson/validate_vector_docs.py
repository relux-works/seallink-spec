#!/usr/bin/env python3
"""Task 3a: validate vector documents against runner-contract defs (Draft 2020-12, referencing Registry).

 - vectors/refusal-coverage-matrix.json  vs  #/$defs/RefusalMatrixDocument (and the root oneOf)
 - vectors/security-conformance.json     vs  #/$defs/SecurityConformanceDocument (and the root oneOf)
   (validated case-by-case against #/$defs/SecurityCase to keep memory/latency bounded, plus the
    document envelope with cases stubbed)
 - direct suites and traces: reports that no runner-contract def exists for them, and validates every
   embedded {"object", "schema"} golden pair (object against the schema pointer it names).
Run from repo root with the venv python. Writes validate_vector_docs.log next to this script.
"""
import json
import os
import sys
import time

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

HERE = os.path.dirname(os.path.abspath(__file__))
LOG = []


def log(s):
    LOG.append(s)
    print(s, flush=True)


def build_registry():
    res = []
    paths = [os.path.join("schemas", f) for f in sorted(os.listdir("schemas")) if f.endswith(".schema.json")]
    paths.append("conformance/schemas/chainview.schema.json")
    ids = {}
    for p in paths:
        with open(p, encoding="utf-8") as f:
            s = json.load(f)
        res.append((s["$id"], Resource.from_contents(s)))
        ids[p] = s["$id"]
    return Registry().with_resources(res), ids


def V(reg, uri):
    return Draft202012Validator({"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": uri}, registry=reg)


def main():
    reg, ids = build_registry()
    RC = ids["schemas/runner-contract.schema.json"]
    # check the meta-schema validity of every schema file
    for p, i in ids.items():
        s = json.load(open(p, encoding="utf-8"))
        errs = list(Draft202012Validator(Draft202012Validator.META_SCHEMA).iter_errors(s))
        log("metaschema %s: %s" % (p, "OK" if not errs else "%d errors: %s" % (len(errs), errs[0].message[:200])))

    # matrix: whole document
    t = time.time()
    m = json.load(open("vectors/refusal-coverage-matrix.json", encoding="utf-8"))
    errs = list(V(reg, RC + "#/$defs/RefusalMatrixDocument").iter_errors(m))
    log("refusal-coverage-matrix.json vs RefusalMatrixDocument: %d errors (%.1fs)" % (len(errs), time.time() - t))
    for e in errs[:20]:
        log("   ERR %s :: %s" % (list(e.absolute_path)[:6], e.message[:300]))
    root_ok = V(reg, RC).is_valid(m)
    log("refusal-coverage-matrix.json vs root schema (oneOf): %s" % ("VALID" if root_ok else "INVALID"))
    del m

    # security: envelope + per-case
    t = time.time()
    s = json.load(open("vectors/security-conformance.json", encoding="utf-8"))
    env = dict(s)
    env["cases"] = [s["cases"][0]]
    eerrs = list(V(reg, RC + "#/$defs/SecurityConformanceDocument").iter_errors(env))
    log("security-conformance.json envelope (1 case) vs SecurityConformanceDocument: %d errors" % len(eerrs))
    vc = V(reg, RC + "#/$defs/SecurityCase")
    bad = 0
    nerr = 0
    for i, c in enumerate(s["cases"]):
        es = list(vc.iter_errors(c))
        if es:
            bad += 1
            nerr += len(es)
            if bad <= 25:
                log("   CASE %s (%s): %d errors; first: %s :: %s" % (c.get("id"), c.get("runner"), len(es),
                                                                   list(es[0].absolute_path)[:8], es[0].message[:300]))
    log("security-conformance.json: %d/%d cases invalid vs SecurityCase (%d errors) (%.1fs)" %
        (bad, len(s["cases"]), nerr, time.time() - t))
    log("security total_cases field == len(cases): %s (%s vs %d)" % (s["total_cases"] == len(s["cases"]), s["total_cases"], len(s["cases"])))
    del s, env

    # direct suites and traces: no runner-contract def; validate embedded golden {object, schema} pairs
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))
    log("runner-contract $defs with 'Document' suffix: %s" % sorted(k for k in rc["$defs"] if k.endswith("Document")))
    files = ["wire-jcs-and-hashes.json", "ledger-scripts-and-opreturn.json", "constraints-and-schemas.json",
             "trace-01-mail-offline-revoke.json", "trace-02-guardian-succession-assent.json",
             "trace-03-delegation-pool-single-use.json", "trace-04-agent-guardian-intake.json"]
    base = RC.rsplit("/schemas/", 1)[0] + "/"
    for f in files:
        d = json.load(open("vectors/" + f, encoding="utf-8"))
        pairs = []

        def walk(o, path):
            if isinstance(o, dict):
                if isinstance(o.get("schema"), str) and "object" in o and o["schema"].startswith("schemas/"):
                    pairs.append((path, o["schema"], o["object"], "expected_refusal" in o))
                for k, v in o.items():
                    walk(v, path + "." + k)
            elif isinstance(o, list):
                for i, v in enumerate(o):
                    walk(v, "%s[%d]" % (path, i))
        walk(d, f)
        ok = fail = neg_ok = neg_fail = 0
        msgs = []
        for path, sch, obj, is_neg in pairs:
            uri = base + sch
            try:
                valid = V(reg, uri).is_valid(obj)
            except Exception as ex:  # unresolvable pointer
                msgs.append("UNRESOLVABLE %s %s %s" % (path, sch, ex))
                fail += 1
                continue
            if is_neg:
                if valid:
                    neg_ok += 1  # negative fixture that schema-validates (expected for semantic negatives)
                else:
                    neg_fail += 1
            else:
                if valid:
                    ok += 1
                else:
                    fail += 1
                    e = next(V(reg, uri).iter_errors(obj))
                    msgs.append("INVALID %s (%s): %s :: %s" % (path, sch, list(e.absolute_path)[:6], e.message[:250]))
        log("%s: embedded positive {object,schema} pairs: %d valid, %d invalid; negative fixtures: %d schema-valid, %d schema-invalid"
            % (f, ok, fail, neg_ok, neg_fail))
        for mm in msgs[:15]:
            log("   " + mm)
    with open(os.path.join(HERE, "validate_vector_docs.log"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(LOG) + "\n")


if __name__ == "__main__":
    main()
